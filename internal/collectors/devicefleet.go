package collectors

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
)

// ManagedDevicesUnionSelect is the union of the $select field sets the
// intune.devices and intune.malware collectors each need from the
// /deviceManagement/managedDevices fleet list. One shared fetch with this
// select serves both: each collector unmarshals only its own fields and ignores
// the rest, so the union is transparent (intune.devices reads complianceState/
// operatingSystem/isEncrypted/lastSyncDateTime; intune.malware reads id/
// operatingSystem to target its per-device windowsProtectionState sweep).
const ManagedDevicesUnionSelect = "?$select=id,complianceState,operatingSystem,isEncrypted,lastSyncDateTime"

// FleetFetcher returns the full /deviceManagement/managedDevices list as raw
// JSON elements. Production inventory collectors use FleetPageFetcher instead
// so they do not have to hold the full fleet in memory.
type FleetFetcher interface {
	ManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder) ([]json.RawMessage, error)
}

// FleetPageFetcher visits managed-device rows in page order; empty pages
// may be omitted. The visitor must treat rows as read-only and must not
// call back into the fetcher.
type FleetPageFetcher interface {
	WalkManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder, visit func([]json.RawMessage) error) error
}

// DirectFleetFetcher is the uncached fetcher: it pages URL through G on
// every call. It is each collector's built-in default (New wires one over the
// collector's OWN $select), so a collector's fetch behavior — and its unit
// tests — are unchanged when no shared cache is injected. The composition root
// overrides it with a CachingFleetFetcher for the real multi-collector run.
type DirectFleetFetcher struct {
	G   GraphClient
	URL string // absolute managedDevices list URL including the caller's own $select
}

// ManagedDevices implements FleetFetcher.
func (f *DirectFleetFetcher) ManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder) ([]json.RawMessage, error) {
	return GetAllValuesRecorded(ctx, f.G, f.URL, nil, outcomes)
}

// WalkManagedDevices implements FleetPageFetcher.
func (f *DirectFleetFetcher) WalkManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder, visit func([]json.RawMessage) error) error {
	return WalkValues(ctx, f.G, f.URL, nil, outcomes, visit)
}

const (
	// Cache only small fleets: the row budget bounds slice overhead and the
	// byte budget bounds raw payloads. Larger fleets are still read in full.
	fleetCacheRows  = 4096
	fleetCacheBytes = 2 << 20
)

// CachingFleetFetcher shares a complete small fleet read within the TTL.
// It streams oversized fleets without caching a prefix. Only one uncached
// walk runs at a time so concurrent callers can reuse a completed small fleet.
// Callers with a cache hit read immutable pages without holding the mutex.
type CachingFleetFetcher struct {
	g   GraphClient
	url string
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	fetched time.Time
	cached  [][]json.RawMessage
}

// NewCachingFleetFetcher builds a caching fetcher over g for the tenant's
// managedDevices fleet (union $select against baseURL), serving a fetched
// result for up to ttl.
func NewCachingFleetFetcher(g GraphClient, baseURL string, ttl time.Duration) *CachingFleetFetcher {
	return &CachingFleetFetcher{
		g:   g,
		url: baseURL + "/deviceManagement/managedDevices" + ManagedDevicesUnionSelect,
		ttl: ttl,
		now: time.Now,
	}
}

// ManagedDevices implements FleetFetcher.
func (f *CachingFleetFetcher) ManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder) ([]json.RawMessage, error) {
	var rows []json.RawMessage
	err := f.WalkManagedDevices(ctx, outcomes, func(page []json.RawMessage) error {
		rows = append(rows, page...)
		return nil
	})
	if err != nil {
		recordPartialPageFailure(outcomes, uint64(len(rows)), recordoutcome.CauseNone)
		return nil, err
	}
	return rows, nil
}

// WalkManagedDevices implements FleetPageFetcher.
func (f *CachingFleetFetcher) WalkManagedDevices(ctx context.Context, outcomes *recordoutcome.Recorder, visit func([]json.RawMessage) error) error {
	f.mu.Lock()
	if err := ctx.Err(); err != nil {
		f.mu.Unlock()
		outcomes.Cause(recordoutcome.CauseForError(err))
		return err
	}
	now := f.now()
	if !f.fetched.IsZero() && now.Sub(f.fetched) < f.ttl {
		cached := f.cached
		f.mu.Unlock()
		for _, page := range cached {
			if err := ctx.Err(); err != nil {
				outcomes.Cause(recordoutcome.CauseForError(err))
				return err
			}
			if err := visit(page); err != nil {
				return err
			}
		}
		return nil
	}
	defer f.mu.Unlock()
	f.cached = nil
	f.fetched = time.Time{}

	var candidate [][]json.RawMessage
	rowsLeft, bytesLeft := fleetCacheRows, fleetCacheBytes
	err := WalkValues(ctx, f.g, f.url, nil, outcomes, func(page []json.RawMessage) error {
		if rowsLeft >= 0 && len(page) > 0 {
			rowsLeft -= len(page)
			for _, raw := range page {
				bytesLeft -= cap(raw)
			}
			if rowsLeft < 0 || bytesLeft < 0 {
				candidate = nil
				rowsLeft = -1
			} else {
				candidate = append(candidate, page)
			}
		}
		return visit(page)
	})
	if err == nil && rowsLeft >= 0 {
		f.cached = candidate
		f.fetched = now
	}
	return err
}
