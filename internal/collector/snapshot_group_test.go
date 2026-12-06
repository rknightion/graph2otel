package collector_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

type groupMember string

func (m groupMember) Name() string                 { return string(m) }
func (groupMember) DefaultInterval() time.Duration { return time.Hour }

func TestGroupedCollectorSchedulesOneReadWithSeparateStatus(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	registry := collector.NewRegistry()
	status := collector.NewStatusTracker()
	recorder := telemetrytest.New()
	var reads atomic.Int32
	registry.RegisterSnapshotGroup([]collector.Collector{groupMember("entra.first"), groupMember("entra.second")}, time.Hour,
		func(_ context.Context, runs map[string]collector.SnapshotRun) error {
			reads.Add(1)
			for name, run := range runs {
				run.Outcomes.Add(recordoutcome.OutcomeFetched, 1)
				run.Outcomes.Add(recordoutcome.OutcomeMapped, 1)
				run.Emitter.LogEvent(telemetry.Event{Name: name, Timestamp: time.Now()})
				run.Outcomes.Add(recordoutcome.OutcomeEmitted, 1)
			}
			stop()
			return nil
		})
	s := collector.NewScheduler(recorder.Emitter(), nil, collector.WithStaggerWindow(0), collector.WithStatusTracker(status))
	if err := s.Run(ctx, registry); !errors.Is(err, context.Canceled) {
		t.Fatalf("scheduler failed to reach the shared read: %v", err)
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("shared read ran %d times, want one", got)
	}
	history := status.Snapshot()
	logs := recorder.LogRecords()
	if len(logs) != 2 || logs[0].EventName == logs[1].EventName {
		t.Fatal("each grouped member must be able to emit its own record")
	}
	for _, name := range []string{"entra.first", "entra.second"} {
		if run, ok := history[name]; !ok || run.LastOutcome.Result != recordoutcome.ResultSuccess {
			t.Errorf("grouped collector %q did not record its successful run", name)
		}
	}
}
