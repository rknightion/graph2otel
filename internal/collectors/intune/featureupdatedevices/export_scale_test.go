package featureupdatedevices

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/metrics"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/exportjob"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

const scalePolicy = "00000000-0000-4000-8000-000000000001"

// featureReportZIP scales the checked-in liveDeviceRows wire shape. Keep the
// live columns and enum/translation pairs but replace all tenant data.
func featureReportZIP(t *testing.T, rowCount int) []byte {
	t.Helper()
	var compressed bytes.Buffer
	zw := zip.NewWriter(&compressed)
	entry, err := zw.Create("report.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "\ufeff"); err != nil {
		t.Fatal(err)
	}
	w := csv.NewWriter(entry)
	w.UseCRLF = true
	if err := w.Write(selectColumns); err != nil {
		t.Fatal(err)
	}
	samples := liveDeviceRows()
	cells := make([]string, len(selectColumns))
	for i := range rowCount {
		for j, col := range selectColumns {
			switch col {
			case "PolicyId":
				cells[j] = scalePolicy
			case "DeviceId":
				cells[j] = scaleDeviceID(i)
			case "DeviceName":
				cells[j] = fmt.Sprintf("test-device-%06d", i)
			case "UPN":
				cells[j] = "report-user@example.invalid"
			default:
				cells[j] = samples[i%len(samples)][col]
			}
		}
		if err := w.Write(cells); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func scaleDeviceID(i int) string { return fmt.Sprintf("00000000-0000-4000-9000-%012d", i) }

type zippedReport []byte

func (r zippedReport) RawPost(context.Context, string, []byte, map[string]string) ([]byte, error) {
	return []byte(`{"id":"scale-job"}`), nil
}

func (r zippedReport) RawGetWithHeaders(context.Context, string, map[string]string) ([]byte, error) {
	return []byte(`{"status":"completed","url":"https://blob.example.invalid/report","expirationDateTime":"2026-01-01T01:00:00Z"}`), nil
}

func (r zippedReport) Download(context.Context, string) ([]byte, error) { return r, nil }

func featureReportCollector(payload []byte) *Collector {
	graph := &fakeGraph{bodies: map[string]string{
		profilesURL: `{"value":[{"id":"` + scalePolicy + `","displayName":"Scale policy","featureUpdateVersion":"Windows 11, version 25H2"}]}`,
	}}
	report := zippedReport(payload)
	client := exportjob.New(report, report, exportjob.Options{Now: func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}})
	return New(graph, client, nil)
}

// Keep the parser/collector comparison independent of sink retention. Validate
// each handed-off event without storing 100k log bodies in the test harness.
type scaleEmitter struct {
	telemetry.Emitter
	count, invalid int
	onFirstLog     func()
}

// Export-job metrics have their own golden in internal/exportjob. Keep them
// out of the collector's capture while forwarding its metrics to TestMain.
func (e *scaleEmitter) Counter(name, unit, description string, value float64, attrs telemetry.Attrs) {
	if !strings.HasPrefix(name, "graph2otel.report_job.") {
		e.Emitter.Counter(name, unit, description, value, attrs)
	}
}

func (e *scaleEmitter) Gauge(name, unit, description string, value float64, attrs telemetry.Attrs) {
	if !strings.HasPrefix(name, "graph2otel.report_job.") {
		e.Emitter.Gauge(name, unit, description, value, attrs)
	}
}

func (e *scaleEmitter) LogEvent(event telemetry.Event) {
	if event.Name != eventName || event.Attrs[semconv.AttrDeviceId] != scaleDeviceID(e.count) {
		e.invalid++
	}
	e.count++
	if e.count == 1 && e.onFirstLog != nil {
		e.onFirstLog()
	}
}

func TestCollectCancelledDuringExportDoesNotPublishPartialSnapshot(t *testing.T) {
	const rows = 1_000 // larger than the parser's read-ahead
	collector := featureReportCollector(featureReportZIP(t, rows))
	capture := telemetrytest.New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := &scaleEmitter{Emitter: capture.Emitter(), onFirstLog: cancel}
	outcomes := new(recordoutcome.Recorder)
	err := collector.Collect(ctx, e, outcomes)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect returned %v after cancellation on first log; want context.Canceled", err)
	}
	if e.count == 0 || e.count >= rows || e.invalid != 0 {
		t.Fatalf("logs=%d invalid=%d; want an ordered prefix shorter than %d", e.count, e.invalid, rows)
	}
	if points := capture.MetricPoints(metricStates); len(points) != 0 {
		t.Fatalf("published partial counts: %+v", points)
	}
	if summary := outcomes.Snapshot().Summarize(err, false); summary.Result != recordoutcome.ResultPartial || summary.Counts.Emitted != uint64(e.count) {
		t.Fatalf("outcome = %+v; want a partial result with %d emitted logs", summary, e.count)
	}
}

func TestCollectExport100kRows(t *testing.T) {
	const rows = 100_000
	collector := featureReportCollector(featureReportZIP(t, rows))
	capture := telemetrytest.New()
	e := &scaleEmitter{Emitter: capture.Emitter()}
	outcomes := new(recordoutcome.Recorder)
	stop := samplePeakHeap()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := collector.Collect(ctx, e, outcomes)
	base, peak := stop()
	t.Logf("sampled heap objects: baseline=%d bytes peak=%d bytes delta=%d bytes", base, peak, peak-base)
	if err != nil {
		t.Fatal(err)
	}
	if e.count != rows || e.invalid != 0 {
		t.Fatalf("logs=%d invalid/out-of-order=%d; want %d ordered device logs", e.count, e.invalid, rows)
	}
	points := capture.MetricPoints(metricStates)
	// Each block of nine captured rows contains six Success and three
	// InProgress rows. The final extra row is a Success.
	if len(points) != 2 {
		t.Fatalf("aggregate points = %+v; want two state series", points)
	}
	counts := map[any]float64{}
	for _, point := range points {
		counts[point.Attrs[semconv.AttrAggregateState]] = point.Value
	}
	if counts["Success"] != 66_667 || counts["InProgress"] != 33_333 {
		t.Fatalf("state counts = %v; want 66667 Success and 33333 InProgress", counts)
	}
	if summary := outcomes.Snapshot().Summarize(err, false); summary.Result != recordoutcome.ResultSuccess || summary.Counts.Emitted != rows {
		t.Fatalf("outcome = %+v; want %d emitted rows", summary, rows)
	}
}

// Sample allocated Go heap objects (including not-yet-collected garbage), not
// RSS or total allocation. Fixture creation happens before the baseline GC.
func samplePeakHeap() func() (baseline, peak uint64) {
	runtime.GC()
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	read := func() uint64 {
		metrics.Read(samples)
		return samples[0].Value.Uint64()
	}
	baseline := read()
	stop, done := make(chan struct{}), make(chan uint64, 1)
	go func() {
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		peak := baseline
		for {
			select {
			case <-ticker.C:
				peak = max(peak, read())
			case <-stop:
				done <- max(peak, read())
				return
			}
		}
	}()
	return func() (uint64, uint64) {
		close(stop)
		return baseline, <-done
	}
}
