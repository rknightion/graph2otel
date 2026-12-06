package checkpoint

import (
	"os"
	"testing"
	"time"
)

func TestPackedSeenGUIDsKeepExactExpiryAfterRestart(t *testing.T) {
	const stale = "a0000000-0000-4000-8000-000000000001"
	const boundary = "a0000000-0000-4000-8000-000000000002"
	const fresh = "a0000000-0000-4000-8000-000000000003"
	const future = "a0000000-0000-4000-8000-000000000004"
	dir := t.TempDir()
	store := NewStore(dir)
	cp, err := store.Load("tenant", "/events")
	if err != nil {
		t.Fatal(err)
	}
	// Negative Unix nanoseconds test signed times. A sub-second boundary
	// makes rounding, truncating or dropping at equality observable.
	horizon := time.Date(1960, 1, 1, 0, 0, 0, 123, time.UTC)
	cp.OverlapWindow = time.Hour
	cp.Watermark = horizon.Add(cp.OverlapWindow)
	cp.AddSeenID(stale, horizon.Add(-time.Nanosecond))
	cp.AddSeenID(boundary, horizon)
	cp.AddSeenID(fresh, horizon.Add(time.Nanosecond))
	cp.AddSeenID(future, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := store.Save(cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := NewStore(dir).Load(cp.TenantID, cp.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{stale, boundary, fresh, future} {
		if !loaded.HasSeenID(id) {
			t.Errorf("ID %q missing before expiry", id)
		}
	}
	next := loaded.CloneForPoll(true)
	next.EvictStale()
	if !loaded.HasSeenID(stale) || next.HasSeenID(stale) {
		t.Error("stale ID must be evicted by the staged poll without changing the loaded state")
	}
	for _, id := range []string{boundary, fresh, future} {
		if !next.HasSeenID(id) {
			t.Errorf("ID %q incorrectly expired", id)
		}
	}
}

func TestStoreRejectsTruncatedPackedSeenGUID(t *testing.T) {
	store := NewStore(t.TempDir())
	// Valid JSON and base64, but not a complete packed record. Silently
	// loading it as an empty set would turn corruption into replay.
	path := store.path(fileKey("tenant", "/events"))
	if err := os.WriteFile(path, []byte(`{"schema":1,"tenant_id":"tenant","endpoint":"/events","seen_ids":{},"seen_guids_v1":"AA=="}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("tenant", "/events"); err == nil {
		t.Fatal("loaded a truncated packed seen ID without an error")
	}
}
