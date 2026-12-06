package telemetry

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
)

// TestLogDeliveryThroughSlowExporter follows the owner's reproduction through
// newProvider -> Emitter().LogEvent, rather than counting calls to Emit. Paging
// is a producer pause, not an explicit flush or a wait for acknowledgements.
func TestLogDeliveryThroughSlowExporter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pause time.Duration
	}{
		{name: "burst"},
		{name: "paged", pause: 500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const total, page = 5000, 1000
			sink := &slowLogSink{seen: make(map[int64]int), delay: 100 * time.Millisecond}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			p := newProvider(Options{MetricInterval: time.Hour}, resource.Empty(), resource.Empty(), &fakeMetricExporter{}, sink, newOTLPTransportTracker())
			defer func() { _ = p.Shutdown(ctx) }()
			emit := p.Emitter()
			now := time.Now()
			for id := 0; id < total; id++ {
				emit.LogEvent(Event{Name: "entra.probe", Timestamp: now, Attrs: Attrs{"probe_id": id}})
				if tc.pause > 0 && (id+1)%page == 0 && id+1 < total {
					time.Sleep(tc.pause)
				}
				if err := ctx.Err(); err != nil {
					t.Fatalf("producer stalled at record %d: %v", id, err)
				}
			}
			if err := p.Shutdown(ctx); err != nil {
				t.Fatalf("shutdown: %v", err)
			}
			sink.checkDelivery(t, total)
		})
	}
}

type slowLogSink struct {
	mu       sync.Mutex
	seen     map[int64]int
	maxBatch int
	delay    time.Duration
	closed   bool
}

func (s *slowLogSink) Export(ctx context.Context, records []sdklog.Record) error {
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("export after sink closed")
	}
	s.maxBatch = max(s.maxBatch, len(records))
	for i := range records {
		records[i].WalkAttributes(func(kv attribute.KeyValue) bool {
			if kv.Key != "probe_id" {
				return true
			}
			s.seen[kv.Value.AsInt64()]++
			return false
		})
	}
	return nil
}

func (*slowLogSink) ForceFlush(context.Context) error { return nil }

func (s *slowLogSink) Shutdown(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *slowLogSink) checkDelivery(t *testing.T, total int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxBatch > 3000 {
		t.Errorf("largest export carried %d records, want <= 3000", s.maxBatch)
	}
	missing, repeated, unexpected := 0, 0, 0
	for id := 0; id < total; id++ {
		switch s.seen[int64(id)] {
		case 0:
			missing++
		case 1:
		default:
			repeated++
		}
	}
	for id := range s.seen {
		if id < 0 || id >= int64(total) {
			unexpected++
		}
	}
	if missing != 0 || repeated != 0 || unexpected != 0 {
		t.Errorf("slow exporter delivered %d/%d unique IDs: missing=%d repeated=%d unexpected=%d", len(s.seen), total, missing, repeated, unexpected)
	}
}
