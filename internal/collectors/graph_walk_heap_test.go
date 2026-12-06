package collectors

import (
	"context"
	"encoding/json"
	"testing"
)

func BenchmarkInventoryPeakHeapStreamed(b *testing.B) {
	benchmarkInventoryPeakHeap(b, func(g GraphClient, consume func([]json.RawMessage) error) error {
		return WalkValues(context.Background(), g, heapListURL, nil, nil, consume)
	})
}
