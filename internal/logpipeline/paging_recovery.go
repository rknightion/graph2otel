package logpipeline

import (
	"fmt"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
)

// The wire filter renders whole seconds. GeLe can share a single boundary;
// GtLt needs a full second of overlap so neither filter drops the exact join
// timestamp (or the fractional timestamps on either side of it).
const filterResolution = time.Second

func (cfg EndpointConfig) splitReplay() time.Duration {
	if cfg.Flavor == FlavorGtLt {
		return filterResolution
	}
	return 0
}

func (cfg EndpointConfig) pageCap(cp *checkpoint.Checkpoint, from, to time.Time) error {
	if cfg.NoServerFilter {
		return fmt.Errorf("logpipeline: %s: pagination exceeded %d pages; source has no server time filter, watermark held", cfg.Path, maxPages)
	}
	from, to = from.UTC().Truncate(filterResolution), to.UTC().Truncate(filterResolution)
	target := to
	if cp.LogWindowScan != nil {
		target = cp.LogWindowScan.Target
	}
	mid := from.Add(to.Sub(from) / 2).Truncate(filterResolution)
	// The following slice must start strictly later than this one, even
	// with the shared boundary second required by a strict filter.
	mid = later(mid, from.Add(cfg.splitReplay()+filterResolution))
	if !mid.Before(to) {
		if cp.LogWindowScan == nil {
			cp.LogWindowScan = &checkpoint.LogWindowScan{From: from, To: to, Target: target}
		}
		return fmt.Errorf("logpipeline: %s: pagination exceeded %d pages at the time split floor; watermark held", cfg.Path, maxPages)
	}
	cp.LogWindowScan = &checkpoint.LogWindowScan{From: from, To: mid, Target: target}
	return fmt.Errorf("logpipeline: %s: pagination exceeded %d pages; split window, retrying [%s, %s] before %s", cfg.Path, maxPages, from.Format(time.RFC3339), mid.Format(time.RFC3339), target.Format(time.RFC3339))
}

// advanceLogWindow is called only after the entire current slice has drained.
// Grow the next slice after success so a short dense burst does not leave the
// rest of a large, mostly quiet window stuck with tiny slices. Move this cursor
// even when an overlap-only slice cannot move the event watermark.
func (cfg EndpointConfig) advanceLogWindow(cp *checkpoint.Checkpoint, through time.Time) {
	scan := cp.LogWindowScan
	if !through.Before(scan.Target) {
		cp.LogWindowScan = nil
		return
	}
	through = through.UTC().Truncate(filterResolution)
	step := scan.To.Sub(scan.From) - cfg.splitReplay()
	end := through.Add(step).Add(step)
	if end.After(scan.Target) {
		end = scan.Target
	}
	cp.LogWindowScan = &checkpoint.LogWindowScan{From: through.Add(-cfg.splitReplay()), To: end, Target: scan.Target}
}

func pendingLogWindow(cfg EndpointConfig, scan *checkpoint.LogWindowScan) error {
	// The scheduler logs the error and must not clear its cold-start target
	// yet: it normally assumes a nil error covers the whole requested window.
	return fmt.Errorf("logpipeline: %s: split window catch-up pending; next slice [%s, %s], target %s", cfg.Path, scan.From.Format(time.RFC3339), scan.To.Format(time.RFC3339), scan.Target.Format(time.RFC3339))
}
