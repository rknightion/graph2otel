package blobpipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// metricSum totals every recorded point of a metric by name.
func metricSum(r *telemetrytest.Recorder, name string) float64 {
	var s float64
	for _, p := range r.MetricPoints(name) {
		s += p.Value
	}
	return s
}

// gatedConfig maps each record to an event carrying its parsed "time", and
// derives one counter per record, so a test can prove the age gate routes.
func gatedConfig(window time.Duration) ContainerConfig {
	return ContainerConfig{
		Container:     "insights-logs-test",
		Prefix:        "tenantId=t1/",
		CollectorName: "test.collector",
		RecencyWindow: window,
		Map: func(r map[string]any) (telemetry.Event, bool) {
			id, _ := r["id"].(string)
			ts, _ := time.Parse(time.RFC3339Nano, r["time"].(string))
			return telemetry.Event{Name: "test.event", Body: id, Timestamp: ts}, true
		},
		Derive: func(_ map[string]any, _ telemetry.Event) []MetricPoint {
			return []MetricPoint{{
				Name: "entra.test.count", Kind: MetricCounter,
				Unit: "{r}", Desc: "test", Value: 1, Attrs: telemetry.Attrs{},
			}}
		},
	}
}

func tsRec(age time.Duration, id string) string {
	ts := time.Now().Add(-age).UTC().Format(time.RFC3339Nano)
	return fmt.Sprintf(`{"time":%q,"id":%q}`, ts, id) + "\r\n"
}

// A fresh record is counted; an old (backfilled) record is log-only. Both always log.
func TestPoll_GateRoutesMetricsByAge(t *testing.T) {
	src := &fakeSource{blobs: map[string]string{
		"tenantId=t1/h=00/b": tsRec(5*time.Minute, "new") + tsRec(2*time.Hour, "old"),
	}}
	r := telemetrytest.New()
	if err := Poll(context.Background(), gatedConfig(20*time.Minute), newCursor(), src, r.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	if got := len(r.LogRecords()); got != 2 {
		t.Fatalf("log records = %d, want 2 (both records always log)", got)
	}
	if got := metricSum(r, "entra.test.count"); got != 1 {
		t.Fatalf("entra.test.count = %v, want 1 (the old record must not count)", got)
	}
	if got := metricSum(r, metricGated); got != 1 {
		t.Fatalf("%s = %v, want 1", metricGated, got)
	}
	if got := metricSum(r, metricEmitted); got != 1 {
		t.Fatalf("%s = %v, want 1", metricEmitted, got)
	}
}

// A container with no Derive touches no metric and no gate self-obs — log-only, unchanged.
func TestPoll_NoDeriveIsLogOnly(t *testing.T) {
	src := &fakeSource{blobs: map[string]string{
		"tenantId=t1/h=00/b": tsRec(5*time.Minute, "a") + tsRec(2*time.Hour, "b"),
	}}
	cfg := gatedConfig(20 * time.Minute)
	cfg.Derive = nil
	r := telemetrytest.New()
	if err := Poll(context.Background(), cfg, newCursor(), src, r.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if got := len(r.LogRecords()); got != 2 {
		t.Fatalf("log records = %d, want 2", got)
	}
	for _, name := range []string{metricGated, metricEmitted, "entra.test.count"} {
		if got := metricSum(r, name); got != 0 {
			t.Fatalf("%s = %v, want 0 when Derive is nil", name, got)
		}
	}
}

// Re-reading a blob that grew must count only the NEW record, never re-count the
// bytes already past the cursor — the single most likely metric bug (#128 q1).
func TestPoll_ReReadNoDoubleCount(t *testing.T) {
	name := "tenantId=t1/h=00/b"
	a := tsRec(5*time.Minute, "a")
	src := &fakeSource{blobs: map[string]string{name: a}}
	r := telemetrytest.New()
	cur := newCursor()
	cfg := gatedConfig(20 * time.Minute)

	if err := Poll(context.Background(), cfg, cur, src, r.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	src.blobs[name] = a + tsRec(5*time.Minute, "b") // Azure appends a second record
	if err := Poll(context.Background(), cfg, cur, src, r.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll 2: %v", err)
	}

	if got := metricSum(r, "entra.test.count"); got != 2 {
		t.Fatalf("counter = %v across a re-read, want exactly 2 (record 'a' must not be re-counted)", got)
	}
}

// A restart mid-blob (persisted byte offset, fresh emitter) must not re-count the
// records the previous run already emitted (#128 q2). The cursor offset survives;
// the counter's cumulative value resets — each record must still be counted once
// across the two emitters.
func TestPoll_RestartNoDoubleCount(t *testing.T) {
	name := "tenantId=t1/h=00/b"
	a, b := tsRec(5*time.Minute, "a"), tsRec(5*time.Minute, "b")
	src := &fakeSource{blobs: map[string]string{name: a + b}}
	cfg := gatedConfig(20 * time.Minute)
	cfg.MaxBytesPerTick = int64(len(a)) + 5 // consume only record 'a' this tick

	cur := newCursor() // the persisted cursor; the same offsets survive the "restart"

	before := telemetrytest.New()
	if err := Poll(context.Background(), cfg, cur, src, before.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll before restart: %v", err)
	}
	after := telemetrytest.New() // fresh process: new meter, counter resets to 0
	if err := Poll(context.Background(), cfg, cur, src, after.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll after restart: %v", err)
	}

	total := metricSum(before, "entra.test.count") + metricSum(after, "entra.test.count")
	if total != 2 {
		t.Fatalf("counter total across restart = %v, want exactly 2 (no record counted twice)", total)
	}
}

type slowSource struct {
	*fakeSource
	delay     time.Duration
	attempted []string
}

func (s *slowSource) ReadRange(ctx context.Context, container, name string, offset, count int64) ([]byte, error) {
	s.attempted = append(s.attempted, name)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.fakeSource.ReadRange(ctx, container, name, offset, count)
}

type capturedLog struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

type captureLogHandler struct {
	records *[]capturedLog
}

func newCaptureLogger() (*slog.Logger, *captureLogHandler) {
	var records []capturedLog
	h := &captureLogHandler{records: &records}
	return slog.New(h), h
}

func (h *captureLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve().Any()
		return true
	})
	*h.records = append(*h.records, capturedLog{
		level: r.Level,
		msg:   r.Message,
		attrs: attrs,
	})
	return nil
}

func (h *captureLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureLogHandler) deferredInfoCounts() []int64 {
	var out []int64
	for _, r := range *h.records {
		if r.level != slog.LevelInfo {
			continue
		}
		v, ok := r.attrs["deferred"]
		if !ok {
			continue
		}
		if n, ok := v.(int64); ok {
			out = append(out, n)
		}
	}
	return out
}

// With Derive set, Poll reads growing blobs newest first so fresh records reach
// the recency gate ahead of older backfill (#1072).
func TestPoll_DeriveReadsNewestBlobsFirst(t *testing.T) {
	src := &fakeSource{blobs: map[string]string{
		"tenantId=t1/y=2026/m=07/d=16/h=02/m=00/PT1H.json": tsRec(5*time.Minute, "earlier"),
		"tenantId=t1/y=2026/m=07/d=16/h=13/m=00/PT1H.json": tsRec(5*time.Minute, "later"),
	}}
	r := telemetrytest.New()
	if err := Poll(context.Background(), gatedConfig(20*time.Minute), newCursor(), src, r.Emitter(), discardLogger(), nil, nil); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	got := bodies(r)
	want := []string{"later", "earlier"}
	if !slices.Equal(got, want) {
		t.Fatalf("emitted %v, want %v (newest first when Derive is set)", got, want)
	}
}

// With Derive set and slow reads, Poll stops starting growing blobs once the
// tick has run for MetricDerivingInterval (5m), logs the count of remaining
// growing blobs (excluding unchanged ones), keeps fresh records in the newest
// blob inside the recency gate, and finishes the rest on the next tick without
// loss or duplication (#1072).
func TestPoll_DeriveBoundsTickAndKeepsFreshMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			h01 = "tenantId=t1/y=2026/m=07/d=16/h=01/m=00/PT1H.json"
			h02 = "tenantId=t1/y=2026/m=07/d=16/h=02/m=00/PT1H.json"
			h03 = "tenantId=t1/y=2026/m=07/d=16/h=03/m=00/PT1H.json"
			h04 = "tenantId=t1/y=2026/m=07/d=16/h=04/m=00/PT1H.json"
			h05 = "tenantId=t1/y=2026/m=07/d=16/h=05/m=00/PT1H.json"
		)
		unchanged := tsRec(2*time.Hour, "already-read")
		src := &slowSource{
			fakeSource: &fakeSource{blobs: map[string]string{
				h01: tsRec(3*time.Hour, "b1"),
				h02: unchanged,
				h03: tsRec(time.Hour, "b3"),
				h04: tsRec(30*time.Minute, "b4"),
				h05: tsRec(10*time.Minute, "fresh"),
			}},
			delay: 4 * time.Minute,
		}
		cur := newCursor()
		cur.Offsets[h02] = int64(len(unchanged))

		cfg := gatedConfig(20 * time.Minute)
		r1 := telemetrytest.New()
		log1, logs1 := newCaptureLogger()
		if err := Poll(context.Background(), cfg, cur, src, r1.Emitter(), log1, nil, nil); err != nil {
			t.Fatalf("Poll 1: %v", err)
		}

		// Tick 1 reads h05 (0m->4m) and h04 (4m->8m), then stops before h03 (>=5m).
		if got, want := bodies(r1), []string{"fresh", "b4"}; !slices.Equal(got, want) {
			t.Errorf("tick 1 emitted %v, want %v", got, want)
		}
		if cur.Offsets[h03] != 0 || cur.Offsets[h01] != 0 {
			t.Errorf("deferred blob offsets mutated on tick 1: h03=%d h01=%d", cur.Offsets[h03], cur.Offsets[h01])
		}
		if cur.Offsets[h02] != int64(len(unchanged)) {
			t.Errorf("unchanged blob offset = %d, want %d", cur.Offsets[h02], len(unchanged))
		}
		// Fresh record in h05 was read at t+4m (age 14m <= 20m); on base (oldest-first,
		// unbounded) it is read at t+16m (age 26m > 20m) and gated out of metrics.
		if got := metricSum(r1, "entra.test.count"); got != 1 {
			t.Errorf("entra.test.count = %v, want 1 (fresh record must reach derived counter)", got)
		}
		if got := metricSum(r1, metricEmitted); got != 1 {
			t.Errorf("%s = %v, want 1 (reportGate must run on early stop)", metricEmitted, got)
		}
		if got := metricSum(r1, metricGated); got != 1 {
			t.Errorf("%s = %v, want 1 (reportGate must run on early stop)", metricGated, got)
		}
		// Only h03 and h01 are growing; unchanged h02 must not count as deferred.
		if got, want := logs1.deferredInfoCounts(), []int64{2}; !slices.Equal(got, want) {
			t.Errorf("tick 1 deferred Info counts = %v, want %v", got, want)
		}

		// Tick 2 with the same cursor emits the deferred growing blobs and skips unchanged ones.
		r2 := telemetrytest.New()
		log2, logs2 := newCaptureLogger()
		if err := Poll(context.Background(), cfg, cur, src, r2.Emitter(), log2, nil, nil); err != nil {
			t.Fatalf("Poll 2: %v", err)
		}
		if got, want := bodies(r2), []string{"b3", "b1"}; !slices.Equal(got, want) {
			t.Fatalf("tick 2 emitted %v, want %v", got, want)
		}
		if got := logs2.deferredInfoCounts(); len(got) != 0 {
			t.Fatalf("tick 2 deferred Info counts = %v, want none", got)
		}
		if got, want := src.attempted, []string{h05, h04, h03, h01}; !slices.Equal(got, want) {
			t.Fatalf("ReadRange attempts across ticks = %v, want %v", got, want)
		}
		all := append(bodies(r1), bodies(r2)...)
		if want := []string{"fresh", "b4", "b3", "b1"}; !slices.Equal(all, want) {
			t.Fatalf("total emitted across ticks = %v, want %v", all, want)
		}
	})
}

// Stopping early at the deriving tick budget must still run reportGate and
// return any joined errors collected from earlier blobs in the same tick (#1072).
func TestPoll_DeriveEarlyStopStillReportsGateAndJoinedErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			h01 = "tenantId=t1/y=2026/m=07/d=16/h=01/m=00/PT1H.json"
			h02 = "tenantId=t1/y=2026/m=07/d=16/h=02/m=00/PT1H.json"
			h03 = "tenantId=t1/y=2026/m=07/d=16/h=03/m=00/PT1H.json"
		)
		readErr := errors.New("storage read failed")
		src := &slowSource{
			fakeSource: &fakeSource{
				blobs: map[string]string{
					h01: tsRec(time.Hour, "deferred"),
					h02: tsRec(30*time.Minute, "broken"),
					h03: tsRec(5*time.Minute, "fresh"),
				},
				readErr: map[string]error{h02: readErr},
			},
			delay: 3 * time.Minute,
		}
		cur := newCursor()
		r := telemetrytest.New()
		logger, logs := newCaptureLogger()

		err := Poll(context.Background(), gatedConfig(20*time.Minute), cur, src, r.Emitter(), logger, nil, nil)
		if !errors.Is(err, readErr) {
			t.Fatalf("Poll error = %v, want joined %v", err, readErr)
		}
		if got, want := src.attempted, []string{h03, h02}; !slices.Equal(got, want) {
			t.Fatalf("ReadRange attempts = %v, want %v (h01 must be deferred)", got, want)
		}
		if cur.Offsets[h01] != 0 {
			t.Fatalf("deferred h01 offset = %d, want 0", cur.Offsets[h01])
		}
		if got := metricSum(r, "entra.test.count"); got != 1 {
			t.Fatalf("entra.test.count = %v, want 1", got)
		}
		if got := metricSum(r, metricEmitted); got != 1 {
			t.Fatalf("%s = %v, want 1 (reportGate must still run)", metricEmitted, got)
		}
		if got, want := logs.deferredInfoCounts(), []int64{1}; !slices.Equal(got, want) {
			t.Fatalf("deferred Info counts = %v, want %v", got, want)
		}
	})
}

// When the tick passes MetricDerivingInterval on the last growing blob and only
// unchanged blobs remain, Poll must not log deferred work (#1072).
func TestPoll_DeriveDoesNotDeferWhenOnlyUnchangedBlobsRemain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			h01 = "tenantId=t1/y=2026/m=07/d=16/h=01/m=00/PT1H.json"
			h02 = "tenantId=t1/y=2026/m=07/d=16/h=02/m=00/PT1H.json"
		)
		done := tsRec(time.Hour, "done")
		src := &slowSource{
			fakeSource: &fakeSource{blobs: map[string]string{
				h01: done,
				h02: tsRec(5*time.Minute, "fresh"),
			}},
			delay: 6 * time.Minute,
		}
		cur := newCursor()
		cur.Offsets[h01] = int64(len(done))
		r := telemetrytest.New()
		logger, logs := newCaptureLogger()

		if err := Poll(context.Background(), gatedConfig(20*time.Minute), cur, src, r.Emitter(), logger, nil, nil); err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if got, want := bodies(r), []string{"fresh"}; !slices.Equal(got, want) {
			t.Fatalf("emitted %v, want %v", got, want)
		}
		if got := logs.deferredInfoCounts(); len(got) != 0 {
			t.Fatalf("deferred Info counts = %v, want none when only unchanged blobs remain", got)
		}
	})
}

// With Derive nil, Poll keeps chronological order and does not cap tick duration (#1072).
func TestPoll_NoDeriveDoesNotBoundTickDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &slowSource{
			fakeSource: &fakeSource{blobs: map[string]string{
				"tenantId=t1/y=2026/m=07/d=16/h=01/m=00/PT1H.json": tsRec(2*time.Hour, "first"),
				"tenantId=t1/y=2026/m=07/d=16/h=02/m=00/PT1H.json": tsRec(time.Hour, "second"),
			}},
			delay: 6 * time.Minute,
		}
		cfg := gatedConfig(20 * time.Minute)
		cfg.Derive = nil
		r := telemetrytest.New()
		logger, logs := newCaptureLogger()

		if err := Poll(context.Background(), cfg, newCursor(), src, r.Emitter(), logger, nil, nil); err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if got, want := bodies(r), []string{"first", "second"}; !slices.Equal(got, want) {
			t.Fatalf("emitted %v, want %v (chronological and unbounded when Derive is nil)", got, want)
		}
		if got := logs.deferredInfoCounts(); len(got) != 0 {
			t.Fatalf("deferred Info counts = %v, want none when Derive is nil", got)
		}
	})
}
