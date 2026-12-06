package logpipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

const seenTestTenant = "test-tenant"

func seenTestConfig() EndpointConfig {
	return EndpointConfig{
		Path: "/auditLogs/signIns", TimeField: "createdDateTime", OrderByReliable: true,
		SafetyLag: time.Second, Overlap: 2 * time.Hour, Map: mapByID,
	}
}

// driveSeenGUIDs uses bounded synthetic pages, not a prebuilt input slice that
// holds the same strings alive. IDs are distinct, lower-case GUID strings and
// timestamps span two hours. The discard emitter retains no output events.
func driveSeenGUIDs(tb testing.TB, dir string, count int) {
	tb.Helper()
	cfg := seenTestConfig()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	step := cfg.Overlap / time.Duration(count)
	n := 0
	fetch := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		end := min(n+1000, count)
		page := make([]map[string]any, 0, end-n)
		for ; n < end; n++ {
			at := start.Add(step * time.Duration(n))
			page = append(page, map[string]any{
				"id": fmt.Sprintf("a0000000-0000-4000-8000-%012x", n), cfg.TimeField: at.Format(time.RFC3339Nano),
			})
		}
		if n == count {
			return page, "", nil
		}
		return page, fmt.Sprintf("/next/%d", n), nil
	})
	c := NewLogCollector("entra.signins", time.Minute, cfg.SafetyLag, seenTestTenant, cfg, fetch, checkpoint.NewStore(dir))
	if _, err := c.CollectWindow(context.Background(), start, start.Add(cfg.Overlap), discardEmitter{}, nil); err != nil {
		tb.Fatal(err)
	}
	if state := c.CheckpointState(); state == nil || state.SeenIDs != count {
		tb.Fatalf("durable checkpoint state = %+v, want %d seen IDs", state, count)
	}
}

func seenCheckpointInfo(tb testing.TB, dir string) os.FileInfo {
	tb.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		tb.Fatalf("checkpoint directory: got %d entries, want 1; err = %v", len(files), err)
	}
	info, err := files[0].Info()
	if err != nil {
		tb.Fatal(err)
	}
	return info
}

func TestSeenGUIDCheckpointCompaction(t *testing.T) {
	const count = 1000
	dir := t.TempDir()
	driveSeenGUIDs(t, dir, count)
	// Enough room for exact GUIDs + nanoseconds in a binary representation
	// with JSON envelope overhead. Text GUIDs with JSON times cannot fit.
	if size := seenCheckpointInfo(t, dir).Size(); size > 40*count {
		t.Fatalf("GUID checkpoint file = %d bytes for %d IDs, want <= %d bytes", size, count, 40*count)
	}
}

func TestSeenGUIDCheckpointUpgradeAndRestart(t *testing.T) {
	const (
		guid     = "a0000000-0000-4000-8000-000000000001"
		upper    = "A0000000-0000-4000-8000-000000000001"
		opaque   = "key:Case/01"
		other    = "key:case/01"
		late     = "a0000000-0000-4000-8000-000000000002"
		distinct = "b0000000-0000-4000-8000-000000000001"
	)
	dir := t.TempDir()
	cfg := seenTestConfig()
	store := checkpoint.NewStore(dir)
	watermark := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// Seed the released shape by hand, independent of the current writer.
	seed, err := store.Load(seenTestTenant, cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(seed); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, seenCheckpointInfo(t, dir).Name())
	oldJSON := fmt.Sprintf(`{"schema":1,"tenant_id":%q,"endpoint":%q,"watermark":%q,"overlap_window":%d,"seen_ids":{%q:%q,%q:%q}}`,
		seenTestTenant, cfg.Path, watermark.Format(time.RFC3339Nano), cfg.Overlap,
		guid, watermark.Format(time.RFC3339Nano), opaque, watermark.Format(time.RFC3339Nano))
	if err := os.WriteFile(path, []byte(oldJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	poll := func(want []string, ids ...string) {
		t.Helper()
		fetch := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
			rows := make([]map[string]any, 0, len(ids))
			for _, id := range ids {
				rows = append(rows, map[string]any{"id": id, cfg.TimeField: watermark.Add(-time.Minute).Format(time.RFC3339Nano)})
			}
			return rows, "", nil
		})
		rec := telemetrytest.New()
		c := NewLogCollector("entra.signins", time.Minute, cfg.SafetyLag, seenTestTenant, cfg, fetch, checkpoint.NewStore(dir))
		if _, err := c.CollectWindow(t.Context(), watermark, watermark.Add(time.Minute), rec.Emitter(), nil); err != nil {
			t.Fatal(err)
		}
		if got := emittedIDSet(rec); !sameSet(got, want) {
			t.Fatalf("emitted IDs = %v, want %v", got, want)
		}
	}
	poll([]string{upper, other}, guid, upper, opaque, other)
	// The released reader ignores unknown fields. It must still find the
	// exact replay cursor and string keys after the upgrade rewrites the file.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		Schema        int                  `json:"schema"`
		Watermark     time.Time            `json:"watermark"`
		OverlapWindow time.Duration        `json:"overlap_window"`
		SeenIDs       map[string]time.Time `json:"seen_ids"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil {
		t.Fatal(err)
	}
	upgraded, err := store.Load(seenTestTenant, cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Schema != 1 || legacy.Watermark.Before(watermark) || !legacy.Watermark.Equal(upgraded.Watermark) || legacy.OverlapWindow != cfg.Overlap {
		t.Fatalf("released reader lost the replay cursor: %+v", legacy)
	}
	if !legacy.SeenIDs[opaque].Equal(watermark) || len(legacy.SeenIDs) != 3 {
		t.Fatalf("released reader's dedupe keys = %v, want the three exact string keys", legacy.SeenIDs)
	}
	for _, id := range []string{upper, other} {
		if !legacy.SeenIDs[id].Equal(watermark.Add(-time.Minute)) {
			t.Errorf("released reader lost string key %q or its event time", id)
		}
	}
	poll([]string{late, distinct}, guid, upper, opaque, other, late, distinct)
	poll(nil, guid, upper, opaque, other, late, distinct)
}

const seenBenchmarkGUIDs = 830_000

func measureSeenCheckpointHeap(tb testing.TB, store *checkpoint.Store, endpoint string) int64 {
	tb.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cp, err := store.Load(seenTestTenant, endpoint)
	if err != nil {
		tb.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(cp)
	return int64(after.HeapAlloc) - int64(before.HeapAlloc)
}

// BenchmarkSeenGUIDCheckpoint830K reports live heap attributable to one
// loaded checkpoint after GC (not allocated bytes or peak RSS) and durable
// file length. For the guarded hosted comparison run -benchtime=1x -count=3.
func BenchmarkSeenGUIDCheckpoint830K(b *testing.B) {
	const maxHeap, maxFile = 48 << 20, 30 << 20
	dir := b.TempDir()
	driveSeenGUIDs(b, dir, seenBenchmarkGUIDs)
	size := seenCheckpointInfo(b, dir).Size()
	store := checkpoint.NewStore(dir)
	endpoint := seenTestConfig().Path
	var retained int64
	for b.Loop() {
		retained = measureSeenCheckpointHeap(b, store, endpoint)
	}
	b.ReportMetric(float64(retained), "retained-B")
	b.ReportMetric(float64(size), "file-B")
	b.Logf("%d GUIDs: retained heap = %d B; checkpoint file = %d B", seenBenchmarkGUIDs, retained, size)
	if retained > maxHeap || size > maxFile {
		b.Fatalf("checkpoint exceeds budget: want retained heap <= %d B, file <= %d B", maxHeap, maxFile)
	}
}
