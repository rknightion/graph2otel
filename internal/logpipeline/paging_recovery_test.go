package logpipeline

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func TestPageCapRecoveryDrainsWindowAcrossRestart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flavor  FilterFlavor
		ordered bool
	}{
		{"ordered-inclusive", FlavorGeLe, true},
		{"client-sorted-strict", FlavorGtLt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			anchor := base.Add(40 * time.Minute)
			target := base.Add(64 * time.Minute)
			cfg := EndpointConfig{
				Path: "/auditLogs/signIns", TimeField: "createdDateTime", Flavor: tc.flavor,
				OrderByReliable: tc.ordered, SafetyLag: time.Minute, Overlap: anchor.Sub(base),
				PageSize: 1, Map: mapByID,
			}
			dir := t.TempDir()
			store := checkpoint.NewStore(dir)
			cp := newCheckpoint("synthetic-tenant", cfg.Path)
			cp.Watermark = anchor
			cp.OverlapWindow = cfg.Overlap
			knownAt := base.Add(30 * time.Minute)
			cp.SeenIDs.Add("already-seen", knownAt)
			if err := store.Save(cp); err != nil {
				t.Fatal(err)
			}

			want := map[string]int{"already-seen": 0}
			source := &filteredPagingSource{t: t, timeField: cfg.TimeField}
			source.add("already-seen", knownAt)
			add := func(id string, at time.Time) {
				source.add(id, at)
				want[id] = 1
			}
			// The overlap alone is oversized. Progress must walk through it,
			// not spend every retry re-querying it from the unchanged watermark.
			for i := 1; i <= maxPages+100; i++ {
				add(fmt.Sprintf("00000000-0000-4000-8000-%012x", i), base.Add(time.Duration(i)*2*time.Second))
			}
			middle := base.Add(target.Sub(base) / 2)
			add("fractional-join", middle.Add(-500*time.Millisecond))
			add("exact-join", middle)
			add("tail", target.Add(-time.Second))

			out := telemetrytest.New()
			var lastErr error
			var reportedSplit, prematureSuccess bool
			wantWatermark := target.Add(-cfg.SafetyLag)
			poll := func() {
				t.Helper()
				// Rebuild the collector and Store for every poll: no in-memory
				// progress or membership survives from one call to the next.
				source.requests = 0
				c := NewLogCollector("synthetic.signins", time.Minute, cfg.SafetyLag, cp.TenantID, cfg, source, checkpoint.NewStore(dir))
				outcomes := recordoutcome.NewRecorder()
				_, lastErr = c.CollectWindow(t.Context(), anchor, target, out.Emitter(), outcomes)
				if lastErr != nil && strings.Contains(lastErr.Error(), "pagination exceeded 1000 pages") && strings.Contains(lastErr.Error(), "split") {
					reportedSplit = true
				}
				if err := outcomes.Snapshot().Validate(); err != nil {
					t.Fatalf("poll record accounting: %v", err)
				}
				var err error
				cp, err = store.Load(cp.TenantID, cfg.Path)
				if err != nil {
					t.Fatal(err)
				}
				if lastErr == nil && cp.Watermark.Before(wantWatermark) {
					prematureSuccess = true
				}
			}
			for i := 0; i < 12 && !cp.Watermark.Equal(wantWatermark); i++ {
				poll()
			}
			// Assert durable progress first, so the tests-only red fails for
			// the actual bug, not on an error string or an internal page count.
			if !cp.Watermark.Equal(wantWatermark) {
				t.Fatalf("stuck watermark: got %v, want %v after successive polls; last poll: %v", cp.Watermark, wantWatermark, lastErr)
			}
			if lastErr != nil {
				t.Fatalf("completed window should report success: %v", lastErr)
			}
			if prematureSuccess {
				t.Error("reported an unfinished split as success; this can clear the scheduler's cold-start target")
			}
			if !reportedSplit {
				t.Error("no page-cap split message reached the collector error log path")
			}
			assertPagingEmissions(t, out, want)

			// The normal overlap resumes after draining the pinned window, so
			// a newly published row behind the completed watermark still flows.
			add("late-after-recovery", target.Add(-12*time.Minute))
			target = target.Add(2 * time.Minute)
			poll()
			if lastErr != nil {
				t.Fatalf("ordinary overlap after recovery failed: %v", lastErr)
			}
			assertPagingEmissions(t, out, want)
		})
	}
}

func TestPageCapRecoveryHoldsAtEqualTimeFloor(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := base.Add(2500 * time.Millisecond)
	target := base.Add(time.Minute)
	cfg := EndpointConfig{
		Path: "/auditLogs/signIns", TimeField: "createdDateTime", Flavor: FlavorGeLe,
		OrderByReliable: true, SafetyLag: time.Second, Overlap: 2 * time.Second,
		PageSize: 1, Map: mapByID,
	}
	dir := t.TempDir()
	store := checkpoint.NewStore(dir)
	cp := newCheckpoint("synthetic-tenant", cfg.Path)
	cp.Watermark = base.Add(cfg.Overlap)
	if err := store.Save(cp); err != nil {
		t.Fatal(err)
	}
	source := &filteredPagingSource{t: t, timeField: cfg.TimeField}
	want := make(map[string]int)
	for i := range maxPages {
		id := fmt.Sprintf("tied-%d", i)
		source.add(id, at)
		want[id] = 1
	}
	source.add("unvisited-tie", at)
	source.add("unvisited-suffix", target.Add(-time.Second))
	out := telemetrytest.New()
	floorHits := 0
	for i := 0; i < 20 && floorHits < 3; i++ {
		source.requests = 0
		c := NewLogCollector("synthetic.signins", time.Minute, cfg.SafetyLag, cp.TenantID, cfg, source, checkpoint.NewStore(dir))
		_, err := c.CollectWindow(t.Context(), base, target, out.Emitter(), nil)
		if err == nil {
			t.Fatal("incomplete equal-time group must not report a drained window")
		}
		if strings.Contains(err.Error(), "time split floor") {
			floorHits++
		}
		cp, err = store.Load(cp.TenantID, cfg.Path)
		if err != nil {
			t.Fatal(err)
		}
		if !cp.Watermark.Before(at) {
			t.Fatalf("watermark %v crossed the incomplete equal-time group at %v", cp.Watermark, at)
		}
	}
	if floorHits < 3 {
		t.Fatal("did not reach and stay at the time split floor")
	}
	assertPagingEmissions(t, out, want)
	// An endpoint that fails at the floor must retry the same interval, not
	// skip it. Simulate the source becoming pageable after the failure.
	source.rows = slices.Delete(source.rows, maxPages-1, maxPages)
	want["unvisited-tie"] = 1
	want["unvisited-suffix"] = 1
	for range 12 {
		source.requests = 0
		c := NewLogCollector("synthetic.signins", time.Minute, cfg.SafetyLag, cp.TenantID, cfg, source, checkpoint.NewStore(dir))
		if hw, err := c.CollectWindow(t.Context(), base, target, out.Emitter(), nil); err == nil {
			if !hw.Equal(target.Add(-cfg.SafetyLag)) {
				t.Fatalf("recovered watermark = %v, want %v", hw, target.Add(-cfg.SafetyLag))
			}
			assertPagingEmissions(t, out, want)
			return
		}
	}
	t.Fatal("window stayed incomplete after the source became pageable")
}

func assertPagingEmissions(t *testing.T, out *telemetrytest.Recorder, want map[string]int) {
	t.Helper()
	got := make(map[string]int, len(want))
	for _, id := range emittedIDSet(out) {
		got[id]++
		if _, ok := want[id]; !ok {
			t.Errorf("unexpected ID %q", id)
		}
	}
	for id, count := range want {
		if got[id] != count {
			t.Errorf("emitted %q %d times, want %d", id, got[id], count)
		}
	}
}

type pagingRow struct {
	id string
	at time.Time
}

type filteredPagingSource struct {
	t         *testing.T
	timeField string
	rows      []pagingRow
	matching  []pagingRow
	position  int
	requests  int
}

func (s *filteredPagingSource) add(id string, at time.Time) {
	s.rows = append(s.rows, pagingRow{id: id, at: at})
}

func (s *filteredPagingSource) FetchPage(_ context.Context, link string) ([]map[string]any, string, error) {
	s.t.Helper()
	s.requests++
	if s.requests > maxPages {
		s.t.Fatalf("poll fetched more than %d pages", maxPages)
	}
	u, err := url.Parse(link)
	if err != nil {
		s.t.Fatal(err)
	}
	if s.requests == 1 {
		parts := strings.Fields(u.Query().Get("$filter"))
		if len(parts) != 7 || parts[0] != s.timeField || parts[3] != "and" || parts[4] != s.timeField {
			s.t.Fatalf("invalid time filter: %q", parts)
		}
		lo, errLo := time.Parse(time.RFC3339, parts[2])
		hi, errHi := time.Parse(time.RFC3339, parts[6])
		if errLo != nil || errHi != nil || (parts[1] != "ge" && parts[1] != "gt") || (parts[5] != "le" && parts[5] != "lt") {
			s.t.Fatalf("invalid time bounds: %q", parts)
		}
		s.matching = s.matching[:0]
		for _, row := range s.rows {
			afterLo := row.at.After(lo) || (parts[1] == "ge" && row.at.Equal(lo))
			beforeHi := row.at.Before(hi) || (parts[5] == "le" && row.at.Equal(hi))
			if afterLo && beforeHi {
				s.matching = append(s.matching, row)
			}
		}
		slices.SortStableFunc(s.matching, func(a, b pagingRow) int { return a.at.Compare(b.at) })
		s.position = 0
	} else if link != pagingLink(s.position) {
		s.t.Fatalf("want unchanged opaque continuation, got %q", link)
	}
	if s.position >= len(s.matching) {
		return nil, "", nil
	}
	row := s.matching[s.position]
	s.position++
	var next string
	if s.position < len(s.matching) {
		next = pagingLink(s.position)
	}
	return []map[string]any{{"id": row.id, s.timeField: row.at.Format(time.RFC3339Nano)}}, next, nil
}

func pagingLink(position int) string {
	return fmt.Sprintf("https://graph.microsoft.com/v1.0/example?%%24skiptoken=opaque-%d", position)
}
