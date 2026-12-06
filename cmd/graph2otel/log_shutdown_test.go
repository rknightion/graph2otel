package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/startupevent"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

func TestRun_FatalErrorUnblocksLogProducerBeforeDrain(t *testing.T) {
	for _, name := range []string{"tenant_startup", "admin_bind"} {
		t.Run(name, func(t *testing.T) {
			var startupErr error
			var wantFailureLog, wantFailureCause string
			yaml := validStdoutYAML + fmt.Sprintf("checkpoint_dir: %q\n", t.TempDir())
			if name == "tenant_startup" {
				startupErr = errors.New("synthetic tenant startup failure")
				wantFailureLog, wantFailureCause = "refusing to start", startupErr.Error()
			} else {
				wantFailureLog, wantFailureCause = "admin server", syscall.EADDRINUSE.Error()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
				yaml += fmt.Sprintf("admin:\n  enabled: true\n  addr: %q\n", listener.Addr().String())
			}
			path := writeTempConfig(t, yaml)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			sink := &blockedLogOutput{started: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(sink.release) }) }
			producing, fail := make(chan struct{}), make(chan struct{})
			joining, joined, producerDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
			const pending = "admitted record awaiting the stalled sink"
			original, handler := launchTenants, otel.GetErrorHandler()
			t.Cleanup(func() {
				launchTenants = original
				otel.SetErrorHandler(handler)
			})
			launchTenants = func(
				ctx context.Context, _ *config.Config, p *telemetry.Provider, _ *slog.Logger, _ tenantGeoIPReaders,
			) ([]admin.CollectorSource, map[admin.SkipKey]string, *graphclient.WorkloadLimiter, func(), error) {
				// admin.New accepts a snapshotter interface. Like startTenants,
				// return a real limiter even with no Graph clients to register.
				limiter := graphclient.NewWorkloadLimiter()
				select {
				case <-sink.started:
				case <-ctx.Done():
					return nil, nil, limiter, func() {}, ctx.Err()
				}
				e := p.CollectorEmitter(telemetry.Attribution{
					TenantID: "tenant-a", Collector: "entra.probe", Transport: telemetry.TransportGraph,
					TrafficClass: telemetry.TrafficClassSteadyState,
				})
				e.LogEvent(telemetry.Event{Name: "entra.probe", Body: pending, Timestamp: time.Now()})
				go func() {
					defer close(producerDone)
					for i := range 2048 {
						e.LogEvent(telemetry.Event{Name: "entra.probe", Body: "synthetic burst", Timestamp: time.Now()})
						if i == 127 {
							close(producing)
						}
					}
				}()
				select {
				case <-fail:
				case <-ctx.Done():
				}
				return nil, nil, limiter, func() {
					close(joining)
					<-producerDone
					close(joined)
				}, startupErr
			}

			done := make(chan struct{})
			var code int
			var stderr bytes.Buffer
			go func() {
				defer close(done)
				code = run(ctx, []string{"-config", path}, sink, &stderr)
			}()
			defer func() {
				cancel()
				release()
				select {
				case <-done:
					// Also verify the branch in the negative control: cleanup
					// unblocks the join, then run reports the actual fatal error.
					logs := stderr.String()
					if code != 1 || !strings.Contains(logs, wantFailureLog) || !strings.Contains(logs, wantFailureCause) {
						t.Errorf("run did not report the intended fatal error: exit=%d, stderr=%q", code, logs)
					} else {
						t.Logf("confirmed fatal cause: %s", wantFailureCause)
					}
				case <-time.After(8 * time.Second):
					t.Error("run did not exit after cleanup released the sink and stopped the process")
				}
			}()

			select {
			case <-producing:
			case <-done:
				t.Fatal("run exited before the producer could fill the backlog")
			case <-time.After(3 * time.Second):
				t.Fatal("producer made no progress behind a blocked log export")
			}
			select {
			case <-producerDone:
				t.Fatal("producer finished without the sink accepting the startup batch")
			case <-time.After(50 * time.Millisecond):
			}
			close(fail)
			select {
			case <-joining:
			case <-time.After(3 * time.Second):
				t.Fatal("fatal error did not reach the tenant join")
			}
			select {
			case <-joined:
			case <-time.After(3 * time.Second):
				t.Fatal("fatal error did not release the tenant log producer while the sink was still blocked")
			}
			if ctx.Err() != nil {
				t.Fatal("the process context was stopped; test must isolate the fatal error")
			}
			release()
			select {
			case <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("run did not exit after the sink recovered")
			}
			if !strings.Contains(stderr.String(), "reason=admission_closed") {
				t.Error("no loss was reported while admission closed on the blocked producer")
			}
			if got := strings.Count(sink.out.String(), pending); got != 1 {
				t.Errorf("sink received the already admitted record %d times after recovery, want one", got)
			}
		})
	}
}

type blockedLogOutput struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	out     bytes.Buffer
}

func (w *blockedLogOutput) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(startupevent.EventName)) {
		w.once.Do(func() { close(w.started) })
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}
