package blobpipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

func TestPollClassifiesMapperRejections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mapFn func(map[string]any) (telemetry.Event, bool)
		cause recordoutcome.Cause
	}{
		{"undated", func(map[string]any) (telemetry.Event, bool) { return UndatedRecord() }, recordoutcome.CauseMissingEventTime},
		{"rejected", func(map[string]any) (telemetry.Event, bool) { return telemetry.Event{}, false }, recordoutcome.CauseMappingError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "tenantId=t1/a.json"
			const data = "{}\r\n"
			src := &fakeSource{blobs: map[string]string{name: data}}
			cfg := testConfig()
			cfg.CollectorName = "test.mapper_rejections"
			cfg.Map = tc.mapFn
			cur := newCursor()
			outcomes := recordoutcome.NewRecorder()
			r := telemetrytest.New()
			if err := Poll(context.Background(), cfg, cur, src, r.Emitter(), discardLogger(), nil, outcomes); err != nil {
				t.Fatalf("Poll: %v", err)
			}
			got := outcomes.Snapshot()
			if len(got.Causes) != 1 || got.Causes[0] != tc.cause {
				t.Errorf("outcome causes = %v, want [%s]", got.Causes, tc.cause)
			}
			if want := (recordoutcome.Counts{Fetched: 1, Dropped: 1}); got.Counts != want {
				t.Errorf("outcome counts = %+v, want %+v", got.Counts, want)
			}
			if cur.Offsets[name] != int64(len(data)) || len(r.LogRecords()) != 0 {
				t.Error("mapper rejection must consume the record without emitting it")
			}
			points := r.MetricPoints(wirecheck.MetricUnexpected)
			if tc.cause == recordoutcome.CauseMissingEventTime {
				if len(points) != 1 || points[0].Value != 1 || points[0].Attrs[semconv.AttrField] != "event_time" ||
					points[0].Attrs[semconv.AttrKind] != wirecheck.KindMissingField || points[0].Attrs[telemetry.AttrCollector] != cfg.CollectorName {
					t.Errorf("undated watchdog = %+v, want one missing event_time finding for %s", points, cfg.CollectorName)
				}
				if got := metricSum(r, metricRecordsDropped); got != 1 {
					t.Errorf("%s = %v, want 1", metricRecordsDropped, got)
				}
			} else if len(points) != 0 || metricSum(r, metricRecordsDropped) != 0 {
				t.Error("ordinary mapper rejection must not report a missing event time")
			}
		})
	}
}

func TestPollAccountsEachBlobRecordExactlyOnce(t *testing.T) {
	name := "tenantId=t1/y=2026/m=07/d=16/h=00/m=00/PT1H.json"
	src := &fakeSource{blobs: map[string]string{
		name: "{malformed}\r\n" +
			recWithApp("self", "POLLER") +
			recWithApp("rejected", "THIRDPARTY") +
			`{"id":"undated","properties":{"appId":"THIRDPARTY"}}` + "\r\n" +
			recWithApp("valid", "THIRDPARTY"),
	}}
	cfg := selfTestConfig(true, "POLLER", propsAppID)
	cfg.Map = func(rec map[string]any) (telemetry.Event, bool) {
		if rec["id"] == "rejected" {
			return telemetry.Event{}, false
		}
		ev, ok := testConfig().Map(rec)
		if rec["id"] == "valid" {
			ev.Timestamp = time.Now()
		}
		return ev, ok
	}
	// A valid source record may produce several telemetry points, but its
	// emitted outcome is still one source record.
	cfg.Derive = func(map[string]any, telemetry.Event) []MetricPoint {
		return []MetricPoint{
			{Name: "test.one", Kind: MetricCounter, Value: 1},
			{Name: "test.two", Kind: MetricCounter, Value: 1},
		}
	}
	cfg.RecencyWindow = time.Hour

	outcomes := recordoutcome.NewRecorder()
	telemetryRecorder := telemetrytest.New()
	if err := Poll(
		context.Background(), cfg, newCursor(), src, telemetryRecorder.Emitter(),
		discardLogger(), nil, outcomes,
	); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	got := outcomes.Snapshot().Counts
	want := recordoutcome.Counts{
		Fetched:  5,
		Mapped:   1,
		Emitted:  1,
		Filtered: 1,
		Dropped:  2,
		Errored:  1,
	}
	if got != want {
		t.Fatalf("outcome counts = %+v, want %+v", got, want)
	}
	if err := outcomes.Snapshot().Validate(); err != nil {
		t.Fatalf("outcome reconciliation: %v", err)
	}
	if got := len(telemetryRecorder.MetricPoints("test.one")); got != 1 {
		t.Fatalf("test.one points = %d, want 1 to prove the valid record reached Derive", got)
	}
	if got := len(telemetryRecorder.MetricPoints("test.two")); got != 1 {
		t.Fatalf("test.two points = %d, want 1 to prove one record may produce multiple points", got)
	}
}

func TestPollKeepsOutcomeProgressWhenALaterBlobFails(t *testing.T) {
	src := &fakeSource{
		blobs: map[string]string{
			"tenantId=t1/a.json": rec("first"),
			"tenantId=t1/b.json": rec("unreadable"),
		},
		readErr: map[string]error{"tenantId=t1/b.json": errors.New("read failed")},
	}
	outcomes := recordoutcome.NewRecorder()

	err := Poll(
		context.Background(), testConfig(), newCursor(), src,
		telemetrytest.New().Emitter(), discardLogger(), nil, outcomes,
	)
	if err == nil {
		t.Fatal("Poll error = nil, want later blob read failure")
	}

	got := outcomes.Snapshot().Counts
	want := recordoutcome.Counts{Fetched: 1, Mapped: 1, Emitted: 1}
	if got != want {
		t.Fatalf("outcome counts after partial failure = %+v, want %+v", got, want)
	}
	if got := outcomes.Snapshot().Summarize(err, false).Result; got != recordoutcome.ResultPartial {
		t.Fatalf("result after useful progress and a later read failure = %q, want %q", got, recordoutcome.ResultPartial)
	}
}

func TestPollContainsMapperPanicAndAdvancesPastPoisonRecord(t *testing.T) {
	name := "tenantId=t1/y=2026/m=07/d=16/h=00/m=00/PT1H.json"
	data := rec("first") + rec("poison") + rec("last")
	src := &fakeSource{blobs: map[string]string{name: data}}
	cfg := testConfig()
	baseMap := cfg.Map
	cfg.Map = func(row map[string]any) (telemetry.Event, bool) {
		if row["id"] == "poison" {
			panic("bad mapper assumption")
		}
		return baseMap(row)
	}
	cur := newCursor()
	outcomes := recordoutcome.NewRecorder()
	recorder := telemetrytest.New()

	if err := Poll(
		context.Background(), cfg, cur, src, recorder.Emitter(),
		discardLogger(), nil, outcomes,
	); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	wantCounts := recordoutcome.Counts{
		Fetched: 3, Mapped: 2, Emitted: 2, Errored: 1,
	}
	got := outcomes.Snapshot()
	if got.Counts != wantCounts {
		t.Fatalf("outcome counts = %+v, want %+v", got.Counts, wantCounts)
	}
	if len(got.Causes) != 1 || got.Causes[0] != recordoutcome.CauseMappingError {
		t.Fatalf("outcome causes = %v, want [%q]", got.Causes, recordoutcome.CauseMappingError)
	}
	if got := cur.Offsets[name]; got != int64(len(data)) {
		t.Fatalf("cursor offset = %d, want %d (poison record consumed)", got, len(data))
	}
	if got := len(recorder.LogRecords()); got != 2 {
		t.Fatalf("emitted logs = %d, want 2 healthy records around the panic", got)
	}
}

func TestPollClassifiesDeadlineAsTimeout(t *testing.T) {
	outcomes := recordoutcome.NewRecorder()
	err := Poll(
		context.Background(),
		testConfig(),
		newCursor(),
		&fakeSource{listErr: context.DeadlineExceeded},
		telemetrytest.New().Emitter(),
		discardLogger(),
		nil,
		outcomes,
	)
	if err == nil {
		t.Fatal("Poll error = nil, want deadline")
	}
	got := outcomes.Snapshot().Causes
	if len(got) != 1 || got[0] != recordoutcome.CauseTimeout {
		t.Fatalf("causes = %v, want [%q]", got, recordoutcome.CauseTimeout)
	}
}
