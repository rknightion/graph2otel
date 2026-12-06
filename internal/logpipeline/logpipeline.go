// Package logpipeline is the generic watermark-poller engine every
// WindowCollector for a log-shaped Graph endpoint runs on (signIns,
// directoryAudits, provisioning, riskDetections, riskyUsers, Intune
// auditEvents, ...). None of those endpoints support a delta query or a
// reliable server-side cursor, so this package owns, once, the mechanics
// every one of them would otherwise hand-roll: build a time-window $filter,
// follow @odata.nextLink to exhaustion, dedupe by record key against the
// checkpoint's overlap window, emit each record as an OTLP log, and advance
// the watermark. An M3/M5 collector becomes a thin EndpointConfig plus a
// Map function; it does not re-implement pagination, dedupe, or watermark
// math.
package logpipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

// metricSelfExcluded counts Graph-polled records dropped by exclude_self because
// their appId matched the poller's proved authenticated application ID (#176).
// It is the logpipeline analog of blobpipeline's graph2otel.blob.self_excluded, and
// normalizes to graph2otel_logpipeline_self_excluded_total on the Prometheus
// side (#82). A loud, per-collector counter — never a silent drop.
const metricSelfExcluded = "graph2otel.logpipeline.self_excluded"

// Default tuning applied by EndpointConfig.withDefaults when the
// corresponding field is left zero.
const (
	// DefaultSafetyLag trails the poll window's upper bound so the watermark
	// never advances into a range where a record could still be landing.
	DefaultSafetyLag = 15 * time.Minute
	// DefaultOverlap is how far behind the watermark a restart re-queries,
	// to catch events that were still arriving out of order at last poll.
	DefaultOverlap = 2 * time.Hour
	// DefaultPageSize is the $top page size requested per Graph page.
	DefaultPageSize = 1000
	// maxPages bounds the next-link walk per poll. If there is another page
	// at the cap, retry a smaller time slice next poll without claiming the
	// partial walk covered any time range.
	maxPages = 1000
)

// FilterFlavor selects the pair of OData comparison operators Poll builds
// for an endpoint's time-window $filter.
type FilterFlavor int

const (
	// FlavorGeLe builds inclusive `ge`/`le` bounds. Use for endpoints where
	// $orderby asc on the time field is reliable (signIns createdDateTime,
	// directoryAudits activityDateTime).
	FlavorGeLe FilterFlavor = iota
	// FlavorGtLt builds strict `gt`/`lt` bounds. Use for endpoints where
	// $orderby is unreliable (provisioning activityDateTime) — pair with
	// OrderByReliable=false so Poll sorts the drained window client-side
	// instead of trusting server order.
	FlavorGtLt
)

// EndpointConfig describes one log-shaped Graph endpoint: how to query its
// time window and how to turn one raw JSON record into a dedupe id plus an
// OTLP log Event.
type EndpointConfig struct {
	// Path is the Graph API path, e.g. "/auditLogs/signIns". Relative to the
	// v1.0 service root; the real PageFetcher adapter (see
	// graphclient_adapter.go) resolves it against that root.
	Path string
	// BaseURLOverride, when non-empty, replaces the default v1.0 service root
	// for this endpoint's FIRST page — e.g.
	// "https://graph.microsoft.com/beta" for the signInEventTypes-filtered
	// sign-in streams (nonInteractiveUser/servicePrincipal/managedIdentity),
	// which return HTTP 400 on v1.0 ("Could not find a property named
	// 'signInEventTypes'") and exist only on beta. Subsequent pages follow the
	// response's already-absolute @odata.nextLink verbatim, so only the first
	// page URL consults this. The path still carries Path, so the transport's
	// Contains-based workload classification is unaffected by the /beta prefix.
	BaseURLOverride string
	// FilterExtra, when non-empty, is an additional OData $filter predicate
	// ANDed (parenthesized) onto the time-window clause — e.g.
	// "signInEventTypes/any(t: t eq 'nonInteractiveUser')" for the filtered
	// sign-in streams. Left empty for endpoints that filter on time alone.
	FilterExtra string
	// CheckpointKey, when non-empty, overrides Path as the checkpoint
	// namespace (the endpoint component of the (tenant, endpoint) checkpoint
	// key). Several collectors legitimately poll the SAME Path with different
	// FilterExtra — the four sign-in event-type streams all hit
	// "/auditLogs/signIns" — and would otherwise collide on one checkpoint,
	// deduping each other's events away. Each sets a distinct CheckpointKey
	// (e.g. "/auditLogs/signIns#nonInteractiveUser") so their watermarks and
	// SeenIDs stay independent. Defaults to Path when empty.
	CheckpointKey string
	// TimeField is the record's time-window field used in $filter and (when
	// OrderByReliable) $orderby, e.g. "createdDateTime" or
	// "activityDateTime".
	TimeField string
	// Flavor selects the $filter operator pair for TimeField (see
	// FilterFlavor).
	Flavor FilterFlavor
	// OrderByReliable, when true, adds "$orderby={TimeField} asc" to the
	// query and trusts the server's page order. When false, Poll drains the
	// whole window before sorting client-side by the record's parsed
	// TimeField value rather than trusting server order.
	OrderByReliable bool
	// NoServerFilter, when true, omits the server-side time-window $filter
	// entirely — for Intune event endpoints (troubleshootingEvents,
	// autopilotEvents) that reject a $filter on their time field (HTTP 400).
	// The endpoint's whole (retention-bounded) collection is drained and Poll
	// bounds the window CLIENT-SIDE, dropping records outside [from, to]
	// before dedupe/emit, which preserves the "newest <= to" watermark
	// invariant. Heavier than a server-filtered fetch (no lower bound on the
	// wire), so reserve it for endpoints that genuinely reject $filter; verify
	// live before setting it. FilterExtra is ignored when this is set.
	NoServerFilter bool
	// SafetyLag trails the window's upper bound; defaults to
	// DefaultSafetyLag when zero.
	SafetyLag time.Duration
	// Overlap is how far behind the watermark a restart re-queries;
	// defaults to DefaultOverlap when zero.
	Overlap time.Duration
	// PageSize is the requested $top page size; defaults to
	// DefaultPageSize when zero. Negative omits $top for endpoints that
	// negotiate page size through a Prefer header instead.
	PageSize int
	// ExcludeSelf, when true, drops a record whose actor appId (as read by
	// SelfAppID) equals SelfClientID — this tenant's own poller — before it is
	// mapped or emitted, mirroring blobpipeline's self-exhaust filter one
	// transport over (#176). Default false: no filtering. Only the
	// entra.signins.service_principal stream sets it; the self-share there is
	// small (~1.1% live-measured 2026-07-19), so it is opt-in via the tenant's
	// exclude_self flag. A dropped record still advances the window exactly as an
	// empty window would (the watermark reaches to-SafetyLag regardless), so it
	// never causes a re-scan loop.
	ExcludeSelf bool
	// SelfClientID is the poller's application ID proved from this tenant's Graph
	// access token, the value ExcludeSelf compares each record's SelfAppID
	// against. Empty disables the filter even when ExcludeSelf is true — there is
	// no proved "self" to match — rather than matching every empty appId.
	SelfClientID string
	// SelfAppID extracts the actor appId from a raw record. nil disables the
	// filter (a stream whose records carry no appId, i.e. every sign-in stream
	// except service_principal), so ExcludeSelf is a no-op there even when set.
	// It reads the SAME field the Map uses for the appId attribute, so a filtered
	// record and an emitted one agree on identity.
	SelfAppID func(record map[string]any) string
	// CollectorName labels the metricSelfExcluded self-obs counter so a drop is
	// attributable to its stream. Poll needs it because it receives only the
	// EndpointConfig, not the owning collector's name.
	CollectorName string
	// Map turns one raw JSON record (as decoded from the Graph response's
	// "value" array) into its immutable id — used for SeenIDs dedupe across
	// the overlap window — and the OTLP log Event to emit for it.
	//
	// Per-entity detail (UPN, device name, IP address, correlation id, the
	// record's own id) belongs in Event.Attrs as structured log attributes,
	// never surfaced as a metric label — see the project's cardinality
	// guidance. Map need not set Event.Timestamp: Poll parses TimeField from
	// the raw record and fills it in when left zero.
	Map func(record map[string]any) (id string, ev telemetry.Event)
	// Prepare is the alternative to Map for a list row that needs additional
	// reads before it can be emitted. It may return several events for one
	// source row. An error holds the watermark unless Deferred retains a valid
	// ref. Prepared endpoints drain list pages before hydrating discovery rows.
	Prepare PrepareRecord
	// Deferred optionally separates discovery progress from delivery retries.
	Deferred *DeferredPolicy
	// NotBefore is an optional source retention floor, set for this poll. It
	// also retains prepared keys back to that floor, independently of overlap,
	// so an out-of-band fetch can share dedupe with the window.
	NotBefore time.Time
	// MaintainCheckpoint updates optional endpoint state on load. Changes are
	// persisted at the same boundary as the prepared record keys.
	MaintainCheckpoint func(*checkpoint.Checkpoint)
	stage              func(func(*checkpoint.Checkpoint, telemetry.Emitter) func(), telemetry.Emitter)
}

// withDefaults returns a copy of cfg with zero-valued tuning fields replaced
// by their documented defaults.
func (cfg EndpointConfig) withDefaults() EndpointConfig {
	if cfg.SafetyLag <= 0 {
		cfg.SafetyLag = DefaultSafetyLag
	}
	if cfg.Overlap <= 0 {
		cfg.Overlap = DefaultOverlap
	}
	if cfg.PageSize == 0 {
		cfg.PageSize = DefaultPageSize
	}
	return cfg
}

// checkpointKey returns the checkpoint namespace for this endpoint:
// CheckpointKey when set, otherwise Path. See CheckpointKey's field doc for
// why the two are decoupled.
func (cfg EndpointConfig) checkpointKey() string {
	if cfg.CheckpointKey != "" {
		return cfg.CheckpointKey
	}
	return cfg.Path
}

// PageFetcher fetches one page of a Graph collection response, abstracting
// the GET + JSON decode of the "{"value": [...], "@odata.nextLink": "..."}"
// shape so Poll is unit-testable against a fake or an httptest server
// without a live Graph client. See graphclient_adapter.go for the real
// adapter over *graphclient.Client.
type PageFetcher interface {
	// FetchPage GETs pageURL and returns its records plus the opaque
	// @odata.nextLink to follow next (empty when this was the last page).
	FetchPage(ctx context.Context, pageURL string) (records []map[string]any, nextLink string, err error)
}

func cloneCheckpoint(cp *checkpoint.Checkpoint) checkpoint.Checkpoint {
	next := *cp
	next.SeenIDs = maps.Clone(cp.SeenIDs)
	return next
}

// Poll drains [from, to], or one time slice when recovering from a page cap.
// It dedupes against cp.SeenIDs and emits newly-seen records as OTLP logs.
// The caller owns persistence. A page cap can stage a smaller slice and
// delivered ordered keys without advancing Watermark. A complete prefix can
// advance Watermark while returning a catch-up error until the whole pinned
// window drains. Other page failures can replay ordered pages as before.
// Prepared endpoints can commit completed keys and deferred delivery state
// on failure, leaving the window watermark unchanged.
// LogCollector.CollectWindow (collector.go) is the convenience that Loads,
// Polls, and Saves for a WindowCollector.
func Poll(
	ctx context.Context,
	cfg EndpointConfig,
	cp *checkpoint.Checkpoint,
	from, to time.Time,
	fetcher PageFetcher,
	e telemetry.Emitter,
	outcomes *recordoutcome.Recorder,
) (highWater time.Time, err error) {
	cfg = cfg.withDefaults()
	if scan := cp.LogWindowScan; scan != nil && !cfg.NoServerFilter {
		if to.UTC().Truncate(filterResolution).Before(scan.To) {
			return cp.Watermark, pendingLogWindow(cfg, scan)
		}
		from, to = scan.From, scan.To
	}
	working := cloneCheckpoint(cp)

	// Name the transport once per cycle rather than per record: every record
	// drained below is a direct Graph poll by construction (#141).
	e = telemetry.WithTransport(e, telemetry.TransportGraph)

	var queue *deferredQueue
	if cfg.Deferred != nil {
		queue, err = openDeferred(cfg, working.DeferredRecords)
		if err != nil {
			outcomes.Cause(recordoutcome.CauseSourceError)
			return cp.Watermark, err
		}
		defer func() {
			// Retry rotation and completed keys can be saved even when a list
			// or an unrecordable failure holds discovery. Use the same atomic
			// checkpoint as discovery, never a separate delivery cursor.
			cp.DeferredRecords = queue.checkpoint()
			cp.SeenIDs = working.SeenIDs
			if !queue.failed && len(queue.pending) > 0 {
				// The retry budget may not reach every known failure this tick.
				outcomes.Cause(recordoutcome.CauseSourceError)
			}
		}()
		queue.retry(ctx, cfg, &working, e, outcomes)
	}

	type drainedRecord struct {
		id string
		ev telemetry.Event
		t  time.Time
	}

	var rawRecords []map[string]any
	var all []drainedRecord
	selfExcluded := 0
	undated := 0
	newest := working.Watermark
	sawAny := false
	var fetched uint64

	emitDrained := func(d drainedRecord) {
		if d.id == "" {
			// A record with no dedupe id cannot be deduplicated (#262). Emit it —
			// undedupeable is degraded, but dropping a log record is worse — and
			// never store "" in SeenIDs, which would silently dedupe away every
			// later empty-id record in this window. Surface the condition on the
			// watchdog rather than recover from it silently. It still counts as a
			// seen record for watermark advancement.
			wirecheck.Shared(cfg.CollectorName).MissingField(e, semconv.AttrId)
			e.LogEvent(d.ev)
			outcomes.Add(recordoutcome.OutcomeEmitted, 1)
			if !sawAny || d.t.After(newest) {
				newest = d.t
			}
			sawAny = true
			return
		}
		if working.SeenIDs.Has(d.id) {
			outcomes.Add(recordoutcome.OutcomeDeduped, 1)
			return
		}
		e.LogEvent(d.ev)
		outcomes.Add(recordoutcome.OutcomeEmitted, 1)
		working.SeenIDs.Add(d.id, d.t)
		if !sawAny || d.t.After(newest) {
			newest = d.t
		}
		sawAny = true
	}

	processRecord := func(rec map[string]any, stream bool) {
		if cfg.ExcludeSelf && cfg.SelfAppID != nil && cfg.SelfClientID != "" && cfg.SelfAppID(rec) == cfg.SelfClientID {
			selfExcluded++
			outcomes.Add(recordoutcome.OutcomeFiltered, 1)
			return
		}
		id, ev, mapped := mapRecord(cfg.Map, rec)
		if !mapped {
			outcomes.Add(recordoutcome.OutcomeErrored, 1)
			outcomes.Cause(recordoutcome.CauseMappingError)
			return
		}
		t, ok := recordTime(rec, cfg.TimeField)
		if !ok {
			t = ev.Timestamp
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = t
		}
		if t.IsZero() {
			// A zero event time would become arrival time at the OTEL boundary,
			// silently inventing when this event happened (#275). The raw wire
			// field and mapper fallback have both failed, so drop before it can
			// affect emission, dedupe, or the watermark.
			undated++
			outcomes.Add(recordoutcome.OutcomeDropped, 1)
			outcomes.Cause(recordoutcome.CauseMissingEventTime)
			return
		}
		// With no server-side $filter, the endpoint returns its whole
		// collection, so bound the window client-side: drop records outside
		// [from, to]. This keeps newest <= to (watermark invariant) and
		// stops events inside the SafetyLag tail from emitting early.
		if cfg.NoServerFilter && (t.Before(from) || t.After(to)) {
			outcomes.Add(recordoutcome.OutcomeFiltered, 1)
			return
		}
		outcomes.Add(recordoutcome.OutcomeMapped, 1)
		d := drainedRecord{id: id, ev: ev, t: t}
		if stream {
			emitDrained(d)
			return
		}
		all = append(all, d)
	}

	streamPages := cfg.OrderByReliable && cfg.Prepare == nil
	from = later(from, cfg.NotBefore)
	pageURL := buildFirstURL(cfg, from, to)
	if !cfg.NotBefore.IsZero() && to.Before(from) {
		pageURL = ""
	}
	seenURLs := make(map[string]struct{})
	pages := 0
	for pageURL != "" {
		if _, seen := seenURLs[pageURL]; seen {
			if streamPages {
				outcomes.Cause(recordoutcome.CauseSourceError)
			} else {
				failFetchedRecords(outcomes, fetched, recordoutcome.CauseSourceError)
			}
			return cp.Watermark, fmt.Errorf("logpipeline: %s: repeated pagination URL %q", cfg.Path, pageURL)
		}
		seenURLs[pageURL] = struct{}{}
		if pages >= maxPages {
			if streamPages {
				outcomes.Cause(recordoutcome.CauseSourceError)
				// These records were emitted, but even the last ordered
				// timestamp may still have unseen siblings on later pages.
				cp.SeenIDs = working.SeenIDs
			} else {
				failFetchedRecords(outcomes, fetched, recordoutcome.CauseSourceError)
			}
			return cp.Watermark, cfg.pageCap(cp, from, to)
		}
		pages++

		records, next, ferr := fetcher.FetchPage(ctx, pageURL)
		n := uint64(len(records))
		fetched += n
		outcomes.Add(recordoutcome.OutcomeFetched, n)
		if ferr != nil {
			cause := fetchFailureCause(ferr)
			if streamPages {
				outcomes.Add(recordoutcome.OutcomeErrored, n)
				outcomes.Cause(cause)
			} else {
				failFetchedRecords(outcomes, fetched, cause)
			}
			return cp.Watermark, fmt.Errorf("logpipeline: %s: fetch page: %w", cfg.Path, ferr)
		}
		if streamPages {
			for _, rec := range records {
				processRecord(rec, true)
			}
		} else {
			rawRecords = append(rawRecords, records...)
		}
		pageURL = next
	}

	if cfg.Prepare != nil {
		// The list walk is complete. Deliver one fully hydrated row at a time,
		// without holding the expanded window in memory. Remember only rows
		// that finished, even if another row's auxiliary reads fail later.
		sort.SliceStable(rawRecords, func(i, j int) bool {
			a, _ := recordTime(rawRecords[i], cfg.TimeField)
			b, _ := recordTime(rawRecords[j], cfg.TimeField)
			return a.Before(b)
		})
		if queue != nil {
			if err := queue.discover(ctx, cfg, &working, rawRecords, e, outcomes); err != nil {
				return cp.Watermark, fmt.Errorf("logpipeline: %s: prepare discovery row: %w", cfg.Path, err)
			}
		} else {
			var firstPrepareErr error
			for i, rec := range rawRecords {
				if _, err := ingestPrepared(ctx, cfg, &working, rec, e, outcomes); err != nil {
					if firstPrepareErr == nil {
						firstPrepareErr = err
					}
					cause := fetchFailureCause(err)
					if ctx.Err() != nil {
						failFetchedRecords(outcomes, uint64(len(rawRecords[i:])), cause)
						break
					}
					failFetchedRecords(outcomes, 1, cause)
				}
			}
			if firstPrepareErr != nil {
				cp.SeenIDs = working.SeenIDs
				return cp.Watermark, fmt.Errorf("logpipeline: %s: prepare row: %w", cfg.Path, firstPrepareErr)
			}
		}
		// Retention can expire during an outage. If the whole scheduler slice
		// is unavailable, skip straight to the edge of the available range.
		to = later(to, cfg.NotBefore)
	} else if !cfg.OrderByReliable {
		// Map only after the complete page walk succeeds. Client-sorted
		// endpoints deliberately buffer before emission/checkpoint mutation;
		// deferring mapping to the same commit point means a later-page failure
		// classifies every fetched row as errored instead of claiming mapped
		// work that is intentionally retried.
		for _, rec := range rawRecords {
			processRecord(rec, false)
		}

		// $orderby is not honored (or not trusted) server-side for this
		// endpoint: sort the fully-drained window client-side before emitting,
		// so "newest" below reflects real event time, not arrival order.
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, d := range all {
			emitDrained(d)
		}
	}
	if selfExcluded > 0 {
		e.Counter(metricSelfExcluded, "{record}",
			"Graph-polled records dropped by exclude_self because their appId matched the poller's proved authenticated application ID (#176).",
			float64(selfExcluded), telemetry.Attrs{semconv.AttrCollector: cfg.CollectorName})
	}
	for range undated {
		wirecheck.Shared(cfg.CollectorName).MissingField(e, "event_time")
	}

	// In steady state keep the existing newest-event watermark (or the end
	// of an empty/deduped window). During catch-up measure progress by the
	// interval fully read, not by whether a slice had any new records.
	candidate := to
	if working.LogWindowScan != nil && !cfg.NoServerFilter {
		cfg.advanceLogWindow(&working, to)
	} else {
		working.LogWindowScan = nil
		if sawAny {
			candidate = newest
		}
	}
	hw := candidate.Add(-cfg.SafetyLag)
	highWater = working.Watermark
	if hw.After(highWater) {
		highWater = hw
	}

	working.Watermark = highWater
	working.OverlapWindow = cfg.Overlap
	if cfg.Prepare != nil && !cfg.NotBefore.IsZero() {
		working.SeenIDs.Evict(cfg.NotBefore)
	} else if cfg.NoServerFilter {
		working.EvictStale()
	} else {
		horizon := working.Watermark.Add(-cfg.Overlap).Truncate(filterResolution)
		if scan := working.LogWindowScan; scan != nil && scan.From.Before(horizon) {
			// An unfinished slice can start behind Watermark-Overlap.
			// Keep its boundary replay keys even with a short overlap.
			horizon = scan.From
		}
		working.SeenIDs.Evict(horizon)
	}
	*cp = working

	if scan := cp.LogWindowScan; scan != nil {
		return highWater, pendingLogWindow(cfg, scan)
	}
	return highWater, nil
}

// mapRecord contains a mapper panic to the source record that caused it. A
// malformed row may be unusable while its siblings are valid; converting that
// one panic to a bounded mapping_error preserves partial progress without
// leaking the panic text or record contents into telemetry.
func mapRecord(mapper func(map[string]any) (string, telemetry.Event), record map[string]any) (id string, ev telemetry.Event, ok bool) {
	defer func() {
		if recover() != nil {
			id = ""
			ev = telemetry.Event{}
			ok = false
		}
	}()
	id, ev = mapper(record)
	return id, ev, true
}

// failFetchedRecords closes the reconciliation equation when a client-sorted
// page walk aborts before its buffered records can be committed. Every row
// returned in this attempt remains retryable and is therefore errored, never
// mapped.
func failFetchedRecords(outcomes *recordoutcome.Recorder, fetched uint64, cause recordoutcome.Cause) {
	outcomes.Add(recordoutcome.OutcomeErrored, fetched)
	outcomes.Cause(cause)
}

// fetchFailureCause reduces fetch/decode errors to the frozen bounded causes.
// Raw error strings remain in the returned Poll error for operator logs only;
// they never become a metric dimension.
func fetchFailureCause(err error) recordoutcome.Cause {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		return recordoutcome.CauseDecodeError
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return recordoutcome.CauseTimeout
	default:
		return recordoutcome.CauseSourceError
	}
}

// buildFirstURL builds the first page URL for cfg's time window [from, to]:
// a $filter using cfg.Flavor's operators on cfg.TimeField, "$orderby
// {TimeField} asc" ONLY when cfg.OrderByReliable, and $top=cfg.PageSize.
// Every subsequent page is fetched by following the previous page's opaque
// @odata.nextLink verbatim — Poll never builds $skip itself.
func buildFirstURL(cfg EndpointConfig, from, to time.Time) string {
	q := url.Values{}
	if !cfg.NoServerFilter {
		q.Set("$filter", buildFilter(cfg, from, to))
	}
	if cfg.OrderByReliable {
		q.Set("$orderby", cfg.TimeField+" asc")
	}
	if cfg.PageSize > 0 {
		q.Set("$top", strconv.Itoa(cfg.PageSize))
	}
	base := graphV1BaseURL
	if cfg.BaseURLOverride != "" {
		base = cfg.BaseURLOverride
	}
	return base + cfg.Path + "?" + q.Encode()
}

// buildFilter renders the $filter expression for cfg's time window, in
// RFC3339 UTC, using ge/le for FlavorGeLe or gt/lt for FlavorGtLt.
func buildFilter(cfg EndpointConfig, from, to time.Time) string {
	fromStr := from.UTC().Format(time.RFC3339)
	toStr := to.UTC().Format(time.RFC3339)
	op1, op2 := "ge", "le"
	if cfg.Flavor == FlavorGtLt {
		op1, op2 = "gt", "lt"
	}
	window := fmt.Sprintf("%s %s %s and %s %s %s", cfg.TimeField, op1, fromStr, cfg.TimeField, op2, toStr)
	if cfg.FilterExtra != "" {
		return window + " and (" + cfg.FilterExtra + ")"
	}
	return window
}

// recordTime extracts and parses record[timeField] (an RFC3339 string, as
// every Graph log-shaped time field is documented to be) as the record's
// event time. ok is false when the field is absent, not a string, or fails
// to parse — Poll falls back to whatever Event.Timestamp cfg.Map set.
func recordTime(record map[string]any, timeField string) (time.Time, bool) {
	raw, ok := record[timeField]
	if !ok {
		return time.Time{}, false
	}
	s, ok := raw.(string)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
