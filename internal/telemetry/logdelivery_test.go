package telemetry

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

// Hold the receiver while all domains produce distinct, worst-size events.
// The probe has enough unique payload to cross 32 MiB if fully admitted, and
// reads live heap after GC (not cumulative allocations or an emitter count).
// In addition, blocked producers must resume and deliver their exact IDs.
func TestLogDeliverySharesMemoryBudgetAcrossDomains(t *testing.T) {
	const perDomain = 80
	domains := EventDomains()
	total := len(domains) * perDomain
	gate := make(chan struct{})
	sink := &slowLogSink{
		seen: make(map[int64]int), gate: gate, started: make(chan struct{}, 1),
		domains: domains, perDomain: perDomain,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p, err := newProviderWithExporters(ctx, Options{MetricInterval: time.Hour}, &fakeMetricExporter{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer func() {
		cancel() // release producers even if a check short-circuited
		wg.Wait()
		_ = p.Shutdown(ctx)
	}()
	var base, stalled runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base)

	var completed atomic.Int64
	allStarted := make(chan struct{}, len(domains))
	for d, domain := range domains {
		wg.Go(func() {
			allStarted <- struct{}{}
			for i := 0; i < perDomain && ctx.Err() == nil; i++ {
				p.Emitter().LogEvent(largeProbeEvent(domain, d*perDomain+i))
				completed.Add(1)
			}
		})
	}
	for range domains {
		select {
		case <-allStarted:
		case <-ctx.Done():
			t.Fatal("not all domain producers started")
		}
	}
	select {
	case <-sink.started:
	case <-ctx.Done():
		t.Fatal("sink never received the first batch")
	}

	// Several full-sized requests worth of attempts, with no receiver progress.
	// ReadMemStats observes only this package process. A bounded queue keeps
	// roughly 8 MiB of actual string payload, leaving headroom for host noise.
	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&stalled)
	if delta := int64(stalled.HeapAlloc) - int64(base.HeapAlloc); delta > 32<<20 {
		t.Errorf("live heap grew %d bytes with the sink blocked, want <= 32 MiB", delta)
	} else {
		t.Logf("stalled live heap growth: %d bytes", delta)
	}
	if got := completed.Load(); got < 32 || got > 32<<20/(8192+59_000) {
		t.Errorf("while no export could finish, %d producers' emit calls returned; want a working but bounded backlog", got)
	}
	close(gate)
	wg.Wait()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	sink.checkDelivery(t, total)
}

func largeProbeEvent(domain string, id int) Event {
	return Event{
		Name: domain + ".probe", Body: strings.Repeat("b", 8192), Timestamp: time.Now(),
		Attrs: Attrs{"probe_id": id, "probe_metadata": strings.Repeat("m", 59_980)},
	}
}

type slowLogSink struct {
	mu         sync.Mutex
	seen       map[int64]int
	maxBatch   int
	delay      time.Duration
	closed     bool
	gate       <-chan struct{}
	started    chan struct{}
	domains    []string
	perDomain  int
	badPayload int
}

func (s *slowLogSink) Export(ctx context.Context, records []sdklog.Record) error {
	if s.gate != nil {
		select {
		case s.started <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.gate:
		}
	}
	if s.delay > 0 {
		timer := time.NewTimer(s.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("export after sink closed")
	}
	s.maxBatch = max(s.maxBatch, len(records))
	for i := range records {
		r := &records[i]
		id, metadataBytes := int64(-1), 0
		r.WalkAttributes(func(kv attribute.KeyValue) bool {
			switch kv.Key {
			case "probe_id":
				id = kv.Value.AsInt64()
			case "probe_metadata":
				metadataBytes = len(kv.Value.AsString())
			}
			return true
		})
		s.seen[id]++
		if s.perDomain != 0 {
			var actualDomain string
			for _, kv := range r.Resource().Attributes() {
				if kv.Key == ResourceAttrEventDomain {
					actualDomain = kv.Value.AsString()
				}
			}
			index := int(id) / s.perDomain
			if len(r.Body().AsString()) != 8192 || metadataBytes != 59_980 ||
				id < 0 || index >= len(s.domains) || actualDomain != s.domains[index] {
				s.badPayload++
			}
		}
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
	if s.badPayload != 0 {
		t.Errorf("%d delivered records lost their body, metadata or domain", s.badPayload)
	}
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
	} else {
		t.Logf("sink accepted all %d unique IDs; largest request: %d records", total, s.maxBatch)
	}
}
