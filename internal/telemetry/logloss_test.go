package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const testReceiverMessage = "synthetic event content echoed by the receiver"

func TestLogLossCountsRecordsAfterRetryAndPartialSuccess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		partial    bool
		wantLoss   int
		wantReason string
	}{
		{name: "retry_exhausted", wantLoss: 3, wantReason: "export_failed"},
		{name: "retry_then_partial", partial: true, wantLoss: 1, wantReason: "receiver_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diagnostics := captureOTelDiagnostics(t)
			var calls atomic.Int64
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					http.Error(w, testReceiverMessage, http.StatusServiceUnavailable)
					return
				}
				if !tc.partial {
					// The next Retry-After cannot fit inside the configured
					// retry budget. Exhaust it without sleeping in the test.
					w.Header().Set("Retry-After", "60")
					http.Error(w, testReceiverMessage, http.StatusServiceUnavailable)
					return
				}
				data, err := proto.Marshal(partialLogResponse(1))
				if err != nil {
					t.Errorf("marshal response: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/x-protobuf")
				_, _ = w.Write(data)
			}))
			defer sink.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			// Keep the real OTLP exporter, including its retry loop, while
			// shortening backoff so a retry is quick enough for a check.
			exp, err := otlploghttp.New(ctx, otlploghttp.WithEndpointURL(sink.URL+"/v1/logs"),
				otlploghttp.WithRequestObserver(otlpHTTPRequestObserver{}),
				otlploghttp.WithRetry(otlploghttp.RetryConfig{
					Enabled: true, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond, MaxElapsedTime: time.Second,
				}))
			if err != nil {
				t.Fatal(err)
			}
			metrics := &logLossMetricSink{}
			p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), metrics, exp, newOTLPTransportTracker())
			for id := range 3 {
				p.Emitter().LogEvent(Event{Name: "entra.probe", Body: testReceiverMessage, Attrs: Attrs{"probe_id": id}})
			}
			if err := p.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if got := calls.Load(); got != 2 || p.Transport().Logs.RetryAttempts != 1 {
				t.Errorf("wire calls=%d, transport=%+v; want one retry", got, p.Transport().Logs)
			}
			if p.Delivery().Logs.ExportFailures != 1 || p.Delivery().Logs.DroppedRecords != uint64(tc.wantLoss) {
				t.Errorf("logs delivery=%+v, want one failed callback and %d dropped records", p.Delivery().Logs, tc.wantLoss)
			}
			metrics.check(t, tc.wantLoss)
			diagnostics.check(t, fmt.Sprintf("reason=%s records=%d", tc.wantReason, tc.wantLoss))
		})
	}
}

func TestLogLossCountsGRPCRejectedRecords(t *testing.T) {
	diagnostics := captureOTelDiagnostics(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	collogpb.RegisterLogsServiceServer(server, partialLogService{})
	defer server.Stop()
	defer func() { _ = listener.Close() }()
	go func() { _ = server.Serve(listener) }()

	// Match the normal plaintext loopback setup while keeping the production
	// provider, exporter factory, dial hooks, resource stamps and queue.
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_INSECURE", "true")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	transport := newOTLPTransportTracker()
	logExp, err := newLogExporterWithTransport(ctx, Options{Protocol: "grpc", Endpoint: listener.Addr().String()}, transport)
	if err != nil {
		t.Fatal(err)
	}
	metrics := &logLossMetricSink{}
	p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), metrics, logExp, transport)
	p.Emitter().LogEvent(Event{Name: "m365.probe", Body: testReceiverMessage})
	p.Emitter().LogEvent(Event{Name: "entra.probe", Body: testReceiverMessage})
	if err := p.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	metrics.check(t, 1)
	diagnostics.check(t, "reason=receiver_rejected records=1")
}

// TestLogExporterPreservesRetryBudget verifies that newLogExporterWithTransport
// does not leave upstream OTLP log exporters on their 10-second default export
// timeout, which wraps the entire retry loop since otlploghttp/otlploggrpc
// v0.24.0 and would discard a batch on Retry-After > 10s.
func TestLogExporterPreservesRetryBudget(t *testing.T) {
	t.Run("http_retry_after_15s", func(t *testing.T) {
		var calls atomic.Int64
		sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// Close the TCP connection so http.Transport's per-connection
			// goroutines exit before synctest advances fake time across the
			// 15-second Retry-After wait.
			w.Header().Set("Connection", "close")
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "15")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer sink.Close()

		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			transport := newOTLPTransportTracker()
			exp, err := newLogExporterWithTransport(ctx, Options{
				Protocol: "http",
				Endpoint: sink.URL,
			}, transport)
			if err != nil {
				t.Fatalf("newLogExporterWithTransport: %v", err)
			}

			metrics := &logLossMetricSink{}
			p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), metrics, exp, transport)
			p.Emitter().LogEvent(Event{Name: "entra.probe", Body: "retry-after-15s"})
			if err := p.Shutdown(ctx); err != nil {
				t.Fatalf("shutdown: %v", err)
			}
			if got := calls.Load(); got != 2 {
				t.Errorf("wire calls = %d, want 2 (initial 429 + retry after 15s)", got)
			}
			if got := p.Delivery().Logs.DroppedRecords; got != 0 {
				t.Errorf("dropped records = %d, want 0", got)
			}
			if got := p.Delivery().Logs.ExportFailures; got != 0 {
				t.Errorf("export failures = %d, want 0", got)
			}
			if got := p.Transport().Logs.RetryAttempts; got != 1 {
				t.Errorf("retry attempts = %d, want 1", got)
			}
		})
	})

	t.Run("grpc_export_deadline", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		svc := &deadlineRecordingLogService{}
		server := grpc.NewServer()
		collogpb.RegisterLogsServiceServer(server, svc)
		defer server.Stop()
		defer func() { _ = listener.Close() }()
		go func() { _ = server.Serve(listener) }()

		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_INSECURE", "true")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		exp, err := newLogExporterWithTransport(ctx, Options{
			Protocol: "grpc",
			Endpoint: listener.Addr().String(),
		}, newOTLPTransportTracker())
		if err != nil {
			t.Fatalf("newLogExporterWithTransport: %v", err)
		}

		p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), &logLossMetricSink{}, exp, newOTLPTransportTracker())
		p.Emitter().LogEvent(Event{Name: "entra.probe", Body: "grpc-deadline"})
		if err := p.Shutdown(ctx); err != nil {
			t.Fatalf("shutdown: %v", err)
		}
		remaining := time.Duration(svc.remainingNanos.Load())
		if remaining < 4*time.Minute {
			t.Errorf("gRPC wire deadline remaining = %v, want >= 4m (must not be clamped to 10s default)", remaining)
		}
	})
}

type deadlineRecordingLogService struct {
	collogpb.UnimplementedLogsServiceServer
	remainingNanos atomic.Int64
}

func (s *deadlineRecordingLogService) Export(ctx context.Context, _ *collogpb.ExportLogsServiceRequest) (*collogpb.ExportLogsServiceResponse, error) {
	if deadline, ok := ctx.Deadline(); ok {
		s.remainingNanos.Store(int64(time.Until(deadline)))
	}
	return &collogpb.ExportLogsServiceResponse{}, nil
}

func TestLogLossCountsPendingAndInFlightAtCancelledShutdown(t *testing.T) {
	diagnostics := captureOTelDiagnostics(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	admission, stopAdmission := context.WithCancel(ctx)
	defer stopAdmission()
	sink := &slowLogSink{seen: make(map[int64]int), gate: make(chan struct{}), started: make(chan struct{}, 1)}
	metrics := &logLossMetricSink{}
	p, err := newProviderWithExporters(admission, Options{MetricInterval: time.Hour}, metrics, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = p.Shutdown(ctx)
	}()

	// Force both an active request and a full backlog. Stopping admission
	// must wake the producer before we call Shutdown, as the app joins its
	// scheduler workers first.
	const total = 400
	began := make(chan int, total)
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		for id := range total {
			began <- id
			p.Emitter().LogEvent(largeProbeEvent("m365", id))
		}
	}()
	defer func() {
		stopAdmission()
		<-producerDone
	}()
	select {
	case <-sink.started:
	case <-ctx.Done():
		t.Fatal("sink never received an in-flight request")
	}
	for attempted := 0; attempted < 40; attempted++ {
		select {
		case <-began:
		case <-ctx.Done():
			t.Fatal("producer never offered enough events for both an active and pending batch")
		}
	}
	select {
	case <-producerDone:
		t.Fatal("producer completed an entire burst without the sink accepting a batch")
	case <-time.After(50 * time.Millisecond):
	}
	stopAdmission()
	select {
	case <-producerDone:
	case <-ctx.Done():
		t.Fatal("run cancellation did not unblock producer")
	}
	// Admission loss can be reported while the metrics transport still works.
	p.ReportSelfObs()
	if err := p.mp.ForceFlush(ctx); err != nil {
		t.Fatal(err)
	}
	before := int(p.Delivery().Logs.DroppedRecords)
	if before <= 0 || before >= total {
		t.Fatalf("admission cancelled %d/%d records; test needs both admitted and rejected records", before, total)
	}
	metrics.check(t, before)
	cancel()
	if err := p.Shutdown(ctx); err == nil {
		t.Error("shutdown did not report cancellation")
	}
	if got := p.Delivery().Logs.DroppedRecords; got != total {
		t.Errorf("after cancelled shutdown %d/%d records accounted for", got, total)
	}
	diagnostics.check(t, "reason=admission_closed", "reason=shutdown_cancelled")
}

func TestLogLossShutdownReportsSafeLifecycleFailures(t *testing.T) {
	for _, name := range []string{"live_context", "cancel_during_flush"} {
		t.Run(name, func(t *testing.T) {
			diagnostics := captureOTelDiagnostics(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			remoteErr := errors.New(testReceiverMessage)
			sink := &logLifecycleFailureSink{
				fakeLogExporter: fakeLogExporter{
					forceFlushErrors: []error{remoteErr},
					shutdownErrors:   []error{remoteErr},
				},
			}
			if name == "cancel_during_flush" {
				sink.cancel = cancel
			}
			p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), &fakeMetricExporter{}, sink, newOTLPTransportTracker())
			err := p.Shutdown(ctx)
			if err == nil {
				t.Error("shutdown hid both log exporter lifecycle failures")
			} else {
				text := err.Error()
				if strings.Contains(text, testReceiverMessage) || errors.Is(err, remoteErr) {
					t.Error("shutdown exposed the raw log exporter error")
				}
				for _, phase := range []string{"force flush", "shutdown"} {
					if !strings.Contains(text, "OTLP log exporter "+phase+" failed") {
						t.Errorf("shutdown did not report the log exporter %s failure", phase)
					}
				}
			}
			logs := p.Delivery().Logs
			if logs.ForceFlushFailures != 1 || logs.ShutdownFailures != 1 || logs.DroppedRecords != 0 {
				t.Errorf("delivery state = %+v, want both callback failures and no record loss with an empty queue", logs)
			}
			diagnostics.check(t)
		})
	}
}

type logLifecycleFailureSink struct {
	fakeLogExporter
	cancel context.CancelFunc
}

func (s *logLifecycleFailureSink) ForceFlush(ctx context.Context) error {
	if s.cancel != nil {
		s.cancel()
	}
	return s.fakeLogExporter.ForceFlush(ctx)
}

func partialLogResponse(rejected int64) *collogpb.ExportLogsServiceResponse {
	return &collogpb.ExportLogsServiceResponse{PartialSuccess: &collogpb.ExportLogsPartialSuccess{
		RejectedLogRecords: rejected, ErrorMessage: testReceiverMessage,
	}}
}

type partialLogService struct {
	collogpb.UnimplementedLogsServiceServer
}

func (partialLogService) Export(context.Context, *collogpb.ExportLogsServiceRequest) (*collogpb.ExportLogsServiceResponse, error) {
	return partialLogResponse(1), nil
}

type logLossMetricSink struct {
	fakeMetricExporter
	value     atomic.Int64
	hasLabels atomic.Bool
}

func (s *logLossMetricSink) Export(_ context.Context, rm *metricdata.ResourceMetrics) error {
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "graph2otel.otlp.logs.dropped_records" {
				continue
			}
			if sum, ok := m.Data.(metricdata.Sum[float64]); ok && sum.IsMonotonic {
				for _, dp := range sum.DataPoints {
					s.value.Store(int64(dp.Value))
					if dp.Attributes.Len() != 0 {
						s.hasLabels.Store(true)
					}
				}
			}
		}
	}
	return nil
}

func (s *logLossMetricSink) check(t *testing.T, want int) {
	t.Helper()
	if got := s.value.Load(); got != int64(want) || s.hasLabels.Load() {
		t.Errorf("exported dropped-record counter = %d (has labels=%v), want %d without labels", got, s.hasLabels.Load(), want)
	}
}

type otelDiagnostics struct {
	mu   sync.Mutex
	text strings.Builder
}

func captureOTelDiagnostics(t *testing.T) *otelDiagnostics {
	t.Helper()
	d := &otelDiagnostics{}
	previous := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(previous) })
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		fmt.Fprintln(&d.text, err)
	}))
	return d
}

func (d *otelDiagnostics) check(t *testing.T, want ...string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	text := d.text.String()
	if strings.Contains(text, testReceiverMessage) {
		t.Error("process diagnostics leaked the receiver's event content")
	}
	for _, fragment := range want {
		if !strings.Contains(text, fragment) {
			t.Errorf("missing safe loss diagnostic %q", fragment)
		}
	}
}
