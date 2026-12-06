package checkpoint

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
)

// EventHubPosition is the last completely handled message in a partition.
// Offset is opaque, including on hubs whose offsets are not integers.
type EventHubPosition struct {
	Offset   string `json:"offset"`
	Sequence int64  `json:"sequence"`
}

func eventHubFileKey(tenant, hub, partition string) string {
	hash := sha256.Sum256([]byte(hub))
	return fileKey(tenant, fmt.Sprintf("eventhub\x00%x\x00%s", hash, partition))
}

// LoadEventHubPosition returns a zero position only when no checkpoint exists.
// A broken file fails the read instead of replaying the entire partition.
func (s *Store) LoadEventHubPosition(tenant, hub, partition string) (EventHubPosition, error) {
	key := eventHubFileKey(tenant, hub, partition)
	lock := s.keyLock(key)
	lock.Lock()
	defer lock.Unlock()
	data, err := os.ReadFile(s.path(key)) //nolint:gosec // store path uses a sanitized key
	if os.IsNotExist(err) {
		return EventHubPosition{}, nil
	}
	if err != nil {
		return EventHubPosition{}, fmt.Errorf("read event hub checkpoint: %w", err)
	}
	var pos EventHubPosition
	if err := json.Unmarshal(data, &pos); err != nil {
		return pos, fmt.Errorf("decode event hub checkpoint: %w", err)
	}
	if pos.Offset == "" || pos.Sequence < 0 {
		return pos, fmt.Errorf("invalid event hub checkpoint position")
	}
	return pos, nil
}

// SaveEventHubPosition durably replaces one partition's position. A failure
// must stop that partition before handling the next batch.
func (s *Store) SaveEventHubPosition(tenant, hub, partition string, pos EventHubPosition) error {
	key := eventHubFileKey(tenant, hub, partition)
	lock := s.keyLock(key)
	lock.Lock()
	defer lock.Unlock()
	data, err := json.Marshal(pos)
	if err != nil {
		return fmt.Errorf("encode event hub checkpoint: %w", err)
	}
	return s.writeCheckpoint(s.path(key), data, true)
}
