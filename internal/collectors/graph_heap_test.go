package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

const (
	heapRows     = 100_000
	heapPageSize = 500
	heapListURL  = "https://graph.microsoft.com/v1.0/users"
)

var heapRowPadding = strings.Repeat("x", 256)

// inventoryHeapGraph generates a single response on demand. Neither arm
// preallocates the fixture or records requests in a growing slice.
type inventoryHeapGraph struct {
	page   int
	sample func()
}

func heapPageURL(page int) string {
	if page == 0 {
		return heapListURL
	}
	return fmt.Sprintf("%s?$skiptoken=page%%2B%d%%3D", heapListURL, page)
}

func (g *inventoryHeapGraph) RawGet(ctx context.Context, url string) ([]byte, error) {
	return g.RawGetWithHeaders(ctx, url, nil)
}

func (g *inventoryHeapGraph) RawGetWithHeaders(_ context.Context, url string, _ map[string]string) ([]byte, error) {
	g.sample()
	if g.page >= heapRows/heapPageSize || url != heapPageURL(g.page) {
		return nil, fmt.Errorf("unexpected request for page %d: %q", g.page, url)
	}
	body := make([]byte, 0, heapPageSize*300)
	body = append(body, `{"value":[`...)
	for i := range heapPageSize {
		if i > 0 {
			body = append(body, ',')
		}
		body = fmt.Appendf(body, `{"id":%d,"displayName":"%s"}`, g.page*heapPageSize+i, heapRowPadding)
	}
	g.page++
	body = append(body, ']')
	if g.page < heapRows/heapPageSize {
		body = fmt.Appendf(body, `,"@odata.nextLink":%q`, heapPageURL(g.page))
	}
	return append(body, '}'), nil
}

// BenchmarkInventoryPeakHeapBuffered also runs against the unfixed base.
func BenchmarkInventoryPeakHeapBuffered(b *testing.B) {
	benchmarkInventoryPeakHeap(b, func(g GraphClient, consume func([]json.RawMessage) error) error {
		rows, err := GetAllValues(context.Background(), g, heapListURL, nil)
		if err != nil {
			return err
		}
		return consume(rows)
	})
}

// benchmarkInventoryPeakHeap samples process HeapAlloc at fetch boundaries
// and while the consumer owns its input. Report the maximum sampled increase
// from a post-GC baseline, not allocations/op, RSS or an exact heap maximum.
// Run each arm on its own in a fresh hosted process with -benchtime=1x.
func benchmarkInventoryPeakHeap(b *testing.B, walk func(GraphClient, func([]json.RawMessage) error) error) {
	var maxDelta uint64
	for range b.N {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		baseline, peak := stats.HeapAlloc, stats.HeapAlloc
		sample := func() {
			runtime.ReadMemStats(&stats)
			peak = max(peak, stats.HeapAlloc)
		}
		g := &inventoryHeapGraph{sample: sample}
		seen := 0
		if err := walk(g, func(page []json.RawMessage) error {
			sample()
			for _, raw := range page {
				var row struct {
					ID          *int
					DisplayName string
				}
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				if row.ID == nil || *row.ID != seen || row.DisplayName != heapRowPadding {
					return fmt.Errorf("wrong row at offset %d", seen)
				}
				seen++
				if seen%heapPageSize == 0 {
					sample()
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		if seen != heapRows {
			b.Fatalf("consumer saw %d rows, want %d", seen, heapRows)
		}
		maxDelta = max(maxDelta, peak-baseline)
	}
	b.ReportMetric(float64(maxDelta), "peak-heap-B")
	b.ReportMetric(heapRows, "rows/op")
}
