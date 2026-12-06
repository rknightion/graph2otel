package checkpoint

import "testing"

func TestEventHubCheckpointKeepsTenantHubGroupAndPartitionSeparate(t *testing.T) {
	dir := t.TempDir()
	writer := NewStore(dir)
	type scope struct{ tenant, hubAndGroup, partition string }
	want := map[scope]EventHubPosition{
		{"tenant-a", "namespace\x00hub-a\x00group-a", "0"}: {Offset: "10:12:50", Sequence: 0},
		{"tenant-a", "namespace\x00hub-a\x00group-a", "1"}: {Offset: "132", Sequence: 1},
		{"tenant-b", "namespace\x00hub-a\x00group-a", "0"}: {Offset: "231", Sequence: 2},
		{"tenant-a", "namespace\x00hub-b\x00group-a", "0"}: {Offset: "310", Sequence: 3},
		{"tenant-a", "namespace\x00hub-a\x00group-b", "0"}: {Offset: "444", Sequence: 4},
	}
	for key, pos := range want {
		if err := writer.SaveEventHubPosition(key.tenant, key.hubAndGroup, key.partition, pos); err != nil {
			t.Fatal(err)
		}
	}
	reader := NewStore(dir)
	for key, pos := range want {
		actual, err := reader.LoadEventHubPosition(key.tenant, key.hubAndGroup, key.partition)
		if err != nil || actual != pos {
			t.Errorf("position for %v = %v, %v; want %v", key, actual, err, pos)
		}
	}
}
