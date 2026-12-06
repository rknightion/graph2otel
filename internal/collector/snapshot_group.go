package collector

import (
	"context"
	"time"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// SnapshotRun is one member's attribution and accounting for a shared read.
type SnapshotRun struct {
	Emitter  telemetry.Emitter
	Outcomes *recordoutcome.Recorder
}

type snapshotGroup struct {
	entries []Entry
	collect func(context.Context, map[string]SnapshotRun) error
}

// RegisterSnapshotGroup adds logical collectors which share one indivisible
// read and cursor. They have one cadence but keep their individual status,
// outcomes and telemetry attribution. collect must not retain the run map.
func (r *Registry) RegisterSnapshotGroup(members []Collector, interval time.Duration, collect func(context.Context, map[string]SnapshotRun) error) {
	group := &snapshotGroup{collect: collect}
	for _, c := range members {
		e := Entry{Collector: c, Interval: interval, group: group}
		group.entries = append(group.entries, e)
		r.entries = append(r.entries, e)
	}
}

func (s *Scheduler) runGroupTick(ctx context.Context, group *snapshotGroup, lastSuccess []time.Time) {
	runs := make(map[string]SnapshotRun, len(group.entries))
	var runErr error
	finishes := make([]func(error, any), 0, len(group.entries))
	defer func() {
		panicVal := recover()
		for _, finish := range finishes {
			finish(runErr, panicVal)
		}
	}()
	collectCtx := ctx
	for i, entry := range group.entries {
		memberCtx, outcomes, attribution, finish := s.startTick(ctx, entry, &lastSuccess[i])
		finishes = append(finishes, finish)
		runs[entry.Collector.Name()] = SnapshotRun{Emitter: s.runEmitter(*attribution), Outcomes: outcomes}
		if i == 0 {
			collectCtx = memberCtx
		}
	}
	runErr = group.collect(collectCtx, runs)
	if runErr != nil && !isShutdownCancellation(ctx, runErr) {
		s.logger.Warn("shared collector read failed", "collector", group.entries[0].Collector.Name(), "error", runErr)
	}
}
