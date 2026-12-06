package logpipeline

import (
	"testing"

	"github.com/rknightion/graph2otel/internal/checkpoint"
)

// Scratch-only. Deliberately fail after measurement so the ordinary CI go
// test command prints the values without a workflow change. Never merge.
func TestReportSeenGUIDCheckpoint830K(t *testing.T) {
	dir := t.TempDir()
	driveSeenGUIDs(t, dir, seenBenchmarkGUIDs)
	file := seenCheckpointInfo(t, dir).Size()
	heap := measureSeenCheckpointHeap(t, checkpoint.NewStore(dir), seenTestConfig().Path)
	t.Fatalf("MEASUREMENT ONLY (expected failure): %d GUIDs: retained heap = %d B; checkpoint file = %d B", seenBenchmarkGUIDs, heap, file)
}
