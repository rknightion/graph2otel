package logpipeline

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

// pageFetcherFunc adapts a plain function to PageFetcher, so tests can drive
// Poll without a real Graph client.
type pageFetcherFunc func(ctx context.Context, pageURL string) ([]map[string]any, string, error)

func (f pageFetcherFunc) FetchPage(ctx context.Context, pageURL string) ([]map[string]any, string, error) {
	return f(ctx, pageURL)
}

// mapByID is a minimal EndpointConfig.Map: the record's "id" field is both
// the dedupe id and the sole log attribute.
func mapByID(record map[string]any) (string, telemetry.Event) {
	id, _ := record["id"].(string)
	return id, telemetry.Event{
		Name:  "test.event",
		Body:  id,
		Attrs: telemetry.Attrs{"id": id},
	}
}

func newCheckpoint(tenantID, endpoint string) *checkpoint.Checkpoint {
	return &checkpoint.Checkpoint{TenantID: tenantID, Endpoint: endpoint, SeenIDs: checkpoint.NewSeenIDs()}
}

// TestPollStreamsReliablePageBeforeFetchingNext catches a reliable ordered
// walk regressing to whole-window buffering. Once page one succeeds, its
// record must reach the emitter before Poll asks the source for page two.
func TestPollStreamsReliablePageBeforeFetchingNext(t *testing.T) {
	rec := telemetrytest.New()
	from := time.Date(2026, 7, 26, 10, 0, 0, 0, time.UTC)
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		CollectorName:   "entra.test.streaming",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}

	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		calls++
		if calls == 1 {
			return []map[string]any{{
				"id":              "a",
				"createdDateTime": from.Add(time.Minute).Format(time.RFC3339),
			}}, "page-2", nil
		}
		if got := emittedIDSet(rec); !sameSet(got, []string{"a"}) {
			t.Fatalf("before second fetch emitted = %v, want [a]", got)
		}
		return []map[string]any{{
			"id":              "b",
			"createdDateTime": from.Add(2 * time.Minute).Format(time.RFC3339),
		}}, "", nil
	})

	if _, err := Poll(
		context.Background(),
		cfg,
		newCheckpoint("t1", cfg.Path),
		from,
		from.Add(time.Hour),
		fetcher,
		rec.Emitter(),
		nil,
	); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if got := emittedIDSet(rec); !sameSet(got, []string{"a", "b"}) {
		t.Fatalf("emitted = %v, want [a b]", got)
	}
}

// TestPollDropsUndatedRecords keeps #275's boundary at the ingest engine: an
// event with neither a parseable wire time nor a mapper fallback is not allowed
// to reach the emitter, where a zero timestamp would otherwise become arrival
// time. A valid wire time and an intentional mapper fallback remain valid, and
// dropping the bad row must not stall checkpoint advancement.
func TestPollDropsUndatedRecords(t *testing.T) {
	rec := telemetrytest.New()
	from := time.Date(2026, 7, 25, 10, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	fallback := from.Add(20 * time.Minute)
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		CollectorName:   "entra.test.undated",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map: func(record map[string]any) (string, telemetry.Event) {
			id, _ := record["id"].(string)
			ev := telemetry.Event{Name: "test.event", Body: id}
			if id == "mapper-fallback" {
				ev.Timestamp = fallback
			}
			return id, ev
		},
	}
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "undated"},
			{"id": "malformed", "createdDateTime": "not-rfc3339"},
			{"id": "wire-time", "createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339)},
			{"id": "mapper-fallback"},
		}, "", nil
	})
	cp := newCheckpoint("t1", cfg.Path)

	hw, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	logs := rec.LogRecords()
	if len(logs) != 2 {
		t.Fatalf("emitted %d logs, want 2 (wire time and mapper fallback only)", len(logs))
	}
	if got, want := logs[0].Timestamp, from.Add(10*time.Minute); !got.Equal(want) {
		t.Errorf("wire-time log timestamp = %v, want %v", got, want)
	}
	if got, want := logs[1].Timestamp, fallback; !got.Equal(want) {
		t.Errorf("mapper-fallback log timestamp = %v, want %v", got, want)
	}
	if cp.SeenIDs.Has("undated") {
		t.Error("undated record entered SeenIDs; a retry must be able to reprocess corrected data")
	}
	if cp.SeenIDs.Has("malformed") {
		t.Error("malformed-time record entered SeenIDs; a retry must be able to reprocess corrected data")
	}
	if got, want := hw, fallback.Add(-DefaultSafetyLag); !got.Equal(want) {
		t.Errorf("high-water = %v, want %v (latest valid event minus safety lag)", got, want)
	}
	points := rec.MetricPoints(wirecheck.MetricUnexpected)
	if len(points) != 1 || points[0].Value != 2 || points[0].Attrs[semconv.AttrField] != "event_time" || points[0].Attrs[semconv.AttrKind] != wirecheck.KindMissingField {
		t.Errorf("undated watchdog = %+v, want two missing event_time findings", points)
	}
}

// TestPollEmptyIDRecordsAllEmitted proves #262's engine pattern is not confined
// to jobpipeline: the same empty-id SeenIDs poisoning existed here. Three
// records that map to an empty id in one window must emit three events, "" must
// never enter the dedupe set, and the condition surfaces on the
// graph2otel.api.unexpected watchdog.
func TestPollEmptyIDRecordsAllEmitted(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		CollectorName:   "entra.test",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		// No "id" on any record.
		return []map[string]any{
			{"createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339)},
			{"createdDateTime": from.Add(20 * time.Minute).Format(time.RFC3339)},
			{"createdDateTime": from.Add(30 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})

	cp := newCheckpoint("t1", cfg.Path)
	if _, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if logs := rec.LogRecords(); len(logs) != 3 {
		t.Fatalf("emitted %d log records, want 3 — an empty id must not dedupe later records away", len(logs))
	}
	if cp.SeenIDs.Has("") {
		t.Error(`"" entered SeenIDs — an empty id must never become a dedupe key`)
	}
	if pts := rec.MetricPoints(wirecheck.MetricUnexpected); len(pts) == 0 {
		t.Errorf("expected the %s watchdog counter to fire for the empty-id condition, got none", wirecheck.MetricUnexpected)
	}
}

// TestPollDrainsAllPagesViaNextLink verifies a two-page response is fully
// drained by following @odata.nextLink, and every record across both pages
// is emitted.
func TestPollDrainsAllPagesViaNextLink(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		calls++
		switch calls {
		case 1:
			return []map[string]any{
				{"id": "a", "createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339)},
				{"id": "b", "createdDateTime": from.Add(20 * time.Minute).Format(time.RFC3339)},
			}, "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=page2", nil
		case 2:
			return []map[string]any{
				{"id": "c", "createdDateTime": from.Add(30 * time.Minute).Format(time.RFC3339)},
			}, "", nil
		default:
			t.Fatalf("unexpected page fetch #%d", calls)
			return nil, "", nil
		}
	})

	cp := newCheckpoint("t1", cfg.Path)
	if _, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 page fetches (initial + one nextLink follow), got %d", calls)
	}
	logs := rec.LogRecords()
	if len(logs) != 3 {
		t.Fatalf("expected 3 emitted logs across both pages, got %d: %+v", len(logs), logs)
	}
}

// TestPollRejectsRepeatedNextLinkBeforeEmission makes a self-referential
// nextLink fail when a client-sorted Poll observes the initial URL for a second
// time. The first page must remain uncommitted: no log event may be emitted and
// the checkpoint must be left exactly as it was for the retry.
func TestPollRejectsRepeatedNextLinkBeforeEmission(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: false,
		ExcludeSelf:     true,
		SelfClientID:    "graph2otel-poller",
		SelfAppID: func(record map[string]any) string {
			appID, _ := record["appId"].(string)
			return appID
		},
		CollectorName: "entra.test",
		Map:           mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	cp := newCheckpoint("t1", cfg.Path)
	cp.Watermark = from.Add(-time.Hour)
	cp.SeenIDs.Add("already-seen", from.Add(-2*time.Hour))

	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, pageURL string) ([]map[string]any, string, error) {
		calls++
		if calls > 1 {
			return nil, "", fmt.Errorf("repeat guard was not enforced for %q", pageURL)
		}
		return []map[string]any{{
			"id":              "new-record",
			"createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339),
			"appId":           "graph2otel-poller",
		}}, pageURL, nil
	})

	_, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil)
	if err == nil || !strings.Contains(err.Error(), "repeated pagination URL") {
		t.Fatalf("Poll error = %v, want repeated pagination URL error", err)
	}
	if calls != 1 {
		t.Fatalf("FetchPage calls = %d, want 1: repeat must be rejected before the second fetch", calls)
	}
	if logs := rec.LogRecords(); len(logs) != 0 {
		t.Fatalf("emitted %d logs, want 0 when pagination does not drain", len(logs))
	}
	if points := rec.MetricPoints(metricSelfExcluded); len(points) != 0 {
		t.Fatalf("emitted %d self-exclusion metric points, want 0 when pagination does not drain", len(points))
	}
	if !cp.Watermark.Equal(from.Add(-time.Hour)) {
		t.Errorf("checkpoint watermark = %v, want unchanged %v", cp.Watermark, from.Add(-time.Hour))
	}
	if len(cp.SeenIDs) != 1 || !cp.SeenIDs.Has("already-seen") {
		t.Errorf("checkpoint SeenIDs = %v, want unchanged existing id only", cp.SeenIDs)
	}
}

// TestPollReliableRepeatedNextLinkKeepsPrefixRetryable catches the reliable
// repeat guard reclassifying an already-emitted prefix as errored or committing
// its staged SeenIDs. The source must not be called for the repeated URL, and
// the unchanged caller checkpoint must allow the prefix to replay on retry.
func TestPollReliableRepeatedNextLinkKeepsPrefixRetryable(t *testing.T) {
	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	cp := newCheckpoint("t1", cfg.Path)
	cp.Watermark = from.Add(-time.Hour)
	cp.OverlapWindow = 90 * time.Minute
	cp.SeenIDs.Add("already-seen", from.Add(-30*time.Minute))
	wantCheckpoint := *cp
	wantCheckpoint.SeenIDs = maps.Clone(cp.SeenIDs)

	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, pageURL string) ([]map[string]any, string, error) {
		calls++
		if calls > 1 {
			t.Fatalf("FetchPage called for repeated URL %q", pageURL)
		}
		return []map[string]any{{
			"id":              "prefix",
			"createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339),
		}}, pageURL, nil
	})

	_, pollErr := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), outcomes)
	if pollErr == nil || !strings.Contains(pollErr.Error(), "repeated pagination URL") {
		t.Fatalf("Poll error = %v, want repeated pagination URL error", pollErr)
	}
	if calls != 1 {
		t.Fatalf("FetchPage calls = %d, want 1", calls)
	}
	if got := emittedIDSet(rec); !sameSet(got, []string{"prefix"}) {
		t.Fatalf("emitted prefix = %v, want [prefix]", got)
	}
	assertOutcomeCounts(t, outcomes, outcomeCounts{fetched: 1, mapped: 1, emitted: 1})
	assertOutcomeCauses(t, outcomes, recordoutcome.CauseSourceError)
	if err := outcomes.Snapshot().Validate(); err != nil {
		t.Fatalf("outcome snapshot validation: %v", err)
	}
	if !reflect.DeepEqual(*cp, wantCheckpoint) {
		t.Fatalf("caller checkpoint changed on repeated URL:\n got: %+v\nwant: %+v", *cp, wantCheckpoint)
	}

	retryRecorder := telemetrytest.New()
	if _, err := Poll(
		context.Background(),
		cfg,
		cp,
		from,
		to,
		onePageFetcher([]map[string]any{{
			"id":              "prefix",
			"createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339),
		}}),
		retryRecorder.Emitter(),
		nil,
	); err != nil {
		t.Fatalf("retry Poll: %v", err)
	}
	if got := emittedIDSet(retryRecorder); !sameSet(got, []string{"prefix"}) {
		t.Fatalf("retry emitted = %v, want replayed [prefix]", got)
	}
}

// TestPollRejectsPaginationPastOneThousandPagesBeforeEmission makes the 1001st
// distinct page URL fail before FetchPage. For a client-sorted endpoint a cap
// is a failed drain, not a partial success: buffered records must not emit and
// the checkpoint must remain retryable.
func TestPollRejectsPaginationPastOneThousandPagesBeforeEmission(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: false,
		ExcludeSelf:     true,
		SelfClientID:    "graph2otel-poller",
		SelfAppID: func(record map[string]any) string {
			appID, _ := record["appId"].(string)
			return appID
		},
		CollectorName: "entra.test",
		Map:           mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	cp := newCheckpoint("t1", cfg.Path)
	cp.Watermark = from.Add(-time.Hour)
	cp.SeenIDs.Add("already-seen", from.Add(-2*time.Hour))

	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		calls++
		if calls > 1000 {
			return nil, "", fmt.Errorf("page cap guard was not enforced")
		}
		return []map[string]any{{
			"id":              fmt.Sprintf("record-%d", calls),
			"createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339),
			"appId":           "graph2otel-poller",
		}}, fmt.Sprintf("https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=page-%d", calls+1), nil
	})

	_, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil)
	if err == nil || !strings.Contains(err.Error(), "pagination exceeded 1000 pages") || !strings.Contains(err.Error(), cfg.Path) {
		t.Fatalf("Poll error = %v, want contextual 1000-page cap error for %s", err, cfg.Path)
	}
	if calls != 1000 {
		t.Fatalf("FetchPage calls = %d, want 1000: the 1001st distinct URL must be rejected before fetch", calls)
	}
	if logs := rec.LogRecords(); len(logs) != 0 {
		t.Fatalf("emitted %d logs, want 0 when pagination does not drain", len(logs))
	}
	if points := rec.MetricPoints(metricSelfExcluded); len(points) != 0 {
		t.Fatalf("emitted %d self-exclusion metric points, want 0 when pagination does not drain", len(points))
	}
	if !cp.Watermark.Equal(from.Add(-time.Hour)) {
		t.Errorf("checkpoint watermark = %v, want unchanged %v", cp.Watermark, from.Add(-time.Hour))
	}
	if len(cp.SeenIDs) != 1 || !cp.SeenIDs.Has("already-seen") {
		t.Errorf("checkpoint SeenIDs = %v, want unchanged existing id only", cp.SeenIDs)
	}
}

// TestPollReliablePageCapRemembersDeliveredIDs checks that the cap never
// claims an incomplete walk moved the watermark. A complete prefix can
// be read again without replaying the records it already emitted.
func TestPollReliablePageCapRemembersDeliveredIDs(t *testing.T) {
	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	cp := newCheckpoint("t1", cfg.Path)
	cp.Watermark = from.Add(-time.Hour)
	cp.OverlapWindow = 90 * time.Minute
	cp.SeenIDs.Add("already-seen", from.Add(-30*time.Minute))
	originalWatermark := cp.Watermark

	prefix := make([]map[string]any, maxPages)
	for i := range prefix {
		prefix[i] = map[string]any{
			"id":              fmt.Sprintf("prefix-%d", i),
			"createdDateTime": from.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
		}
	}
	calls := 0
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		if calls >= maxPages {
			t.Fatalf("FetchPage called past %d-page cap", maxPages)
		}
		record := prefix[calls]
		calls++
		return []map[string]any{record}, fmt.Sprintf("page-%d", calls+1), nil
	})

	_, pollErr := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), outcomes)
	if pollErr == nil || !strings.Contains(pollErr.Error(), "pagination exceeded 1000 pages") {
		t.Fatalf("Poll error = %v, want pagination cap error", pollErr)
	}
	if calls != maxPages {
		t.Fatalf("FetchPage calls = %d, want %d", calls, maxPages)
	}
	if got := emittedIDSet(rec); len(got) != maxPages {
		t.Fatalf("emitted prefix records = %d, want %d", len(got), maxPages)
	}
	assertOutcomeCounts(t, outcomes, outcomeCounts{
		fetched: maxPages,
		mapped:  maxPages,
		emitted: maxPages,
	})
	assertOutcomeCauses(t, outcomes, recordoutcome.CauseSourceError)
	if err := outcomes.Snapshot().Validate(); err != nil {
		t.Fatalf("outcome snapshot validation: %v", err)
	}
	if !cp.Watermark.Equal(originalWatermark) || len(cp.SeenIDs) != maxPages+1 || !cp.SeenIDs.Has("already-seen") {
		t.Fatalf("at cap: watermark = %v, seen IDs = %d, want unchanged watermark %v and preserved delivered IDs", cp.Watermark, len(cp.SeenIDs), originalWatermark)
	}
	for _, row := range prefix {
		id := row["id"].(string)
		if !cp.SeenIDs.Has(id) {
			t.Fatalf("emitted ID %q not remembered at cap", id)
		}
	}

	retryRecorder := telemetrytest.New()
	if _, err := Poll(
		context.Background(),
		cfg,
		cp,
		from,
		to,
		onePageFetcher(prefix),
		retryRecorder.Emitter(),
		nil,
	); err == nil || !strings.Contains(err.Error(), "catch-up pending") {
		t.Fatalf("retry Poll: %v, want success only after the suffix drains", err)
	}
	if got := emittedIDSet(retryRecorder); len(got) != 0 {
		t.Fatalf("retry emitted %d records, want no replay of the delivered prefix", len(got))
	}
}

// TestPollDedupesAcrossPollCycles verifies a record already recorded in
// SeenIDs (i.e. re-returned by Graph within the overlap window on a later
// poll) is emitted exactly once, not once per poll.
func TestPollDedupesAcrossPollCycles(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "a", "createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})

	cp := newCheckpoint("t1", cfg.Path)
	if _, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll #1: %v", err)
	}
	if _, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll #2: %v", err)
	}

	logs := rec.LogRecords()
	if len(logs) != 1 {
		t.Fatalf("expected record 'a' emitted exactly once across two poll cycles, got %d: %+v", len(logs), logs)
	}
}

// TestPollAdvancesWatermarkMinusSafetyLagAndPersists verifies the high-water
// mark returned by Poll is newest-drained-timestamp - SafetyLag, and that it
// round-trips through a real checkpoint.Store so a restart resumes from
// watermark - overlap.
func TestPollAdvancesWatermarkMinusSafetyLagAndPersists(t *testing.T) {
	rec := telemetrytest.New()
	store := checkpoint.NewStore(t.TempDir())

	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		SafetyLag:       15 * time.Minute,
		Overlap:         2 * time.Hour,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	newestEvent := from.Add(45 * time.Minute)

	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "a", "createdDateTime": newestEvent.Format(time.RFC3339)},
		}, "", nil
	})

	cp, err := store.Load("tenant1", cfg.Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	hw, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	wantHW := newestEvent.Add(-cfg.SafetyLag)
	if !hw.Equal(wantHW) {
		t.Fatalf("high water = %v, want %v", hw, wantHW)
	}
	if err := store.Save(cp); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := store.Load("tenant1", cfg.Path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.Watermark.Equal(wantHW) {
		t.Fatalf("reloaded watermark = %v, want %v", reloaded.Watermark, wantHW)
	}

	resumeFrom := reloaded.Watermark.Add(-reloaded.OverlapWindow)
	wantResume := wantHW.Add(-cfg.Overlap)
	if !resumeFrom.Equal(wantResume) {
		t.Fatalf("restart resume-from = %v, want watermark - overlap = %v", resumeFrom, wantResume)
	}
}

// TestPollCapturesLateArrivingEventInsideOverlap verifies an event whose
// timestamp is older than a prior poll's watermark, but which only shows up
// on a later poll (e.g. Graph indexed it late), is still captured as long as
// the caller re-queries the overlap window that contains it — dedupe is by
// id, never by "is this older than the watermark".
func TestPollCapturesLateArrivingEventInsideOverlap(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		SafetyLag:       5 * time.Minute,
		Overlap:         2 * time.Hour,
		Map:             mapByID,
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cp := newCheckpoint("t1", cfg.Path)

	fetch1 := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "a", "createdDateTime": base.Add(10 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})
	if _, err := Poll(context.Background(), cfg, cp, base, base.Add(30*time.Minute), fetch1, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll cycle 1: %v", err)
	}

	// Cycle 2 re-queries back to `base` (the overlap window) and Graph now
	// also surfaces a late-arriving "z" event timestamped BEFORE cycle 1's
	// watermark, alongside the already-seen "a".
	fetch2 := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "z", "createdDateTime": base.Add(3 * time.Minute).Format(time.RFC3339)},
			{"id": "a", "createdDateTime": base.Add(10 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})
	if _, err := Poll(context.Background(), cfg, cp, base, base.Add(30*time.Minute), fetch2, rec.Emitter(), nil); err != nil {
		t.Fatalf("Poll cycle 2: %v", err)
	}

	logs := rec.LogRecords()
	if len(logs) != 2 {
		t.Fatalf("expected 2 emitted logs total ('a' once, 'z' once), got %d: %+v", len(logs), logs)
	}
	seen := map[string]bool{}
	for _, l := range logs {
		seen[l.Attrs["id"]] = true
	}
	if !seen["z"] {
		t.Fatalf("expected late-arriving event 'z' to be captured, logs=%+v", logs)
	}
	if !seen["a"] {
		t.Fatalf("expected 'a' still present exactly once, logs=%+v", logs)
	}
}

// TestBuildFilterGeLe verifies the ge/le operator pair used for endpoints
// where $orderby asc is reliable (signIns, directoryAudits).
func TestBuildFilterGeLe(t *testing.T) {
	cfg := EndpointConfig{TimeField: "createdDateTime", Flavor: FlavorGeLe}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)

	got := buildFilter(cfg, from, to)
	want := "createdDateTime ge 2026-01-01T00:00:00Z and createdDateTime le 2026-01-01T01:00:00Z"
	if got != want {
		t.Fatalf("buildFilter(GeLe) = %q, want %q", got, want)
	}
}

// TestBuildFilterGtLt verifies the strict gt/lt operator pair used for
// endpoints where $orderby is unreliable (provisioning).
func TestBuildFilterGtLt(t *testing.T) {
	cfg := EndpointConfig{TimeField: "activityDateTime", Flavor: FlavorGtLt}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)

	got := buildFilter(cfg, from, to)
	want := "activityDateTime gt 2026-01-01T00:00:00Z and activityDateTime lt 2026-01-01T01:00:00Z"
	if got != want {
		t.Fatalf("buildFilter(GtLt) = %q, want %q", got, want)
	}
}

// TestBuildFilterAppendsFilterExtra verifies that a non-empty FilterExtra is
// ANDed onto the time-window clause (parenthesized), so an endpoint like the
// beta signInEventTypes-filtered sign-in streams can narrow the window query
// without re-implementing the time bounds.
func TestBuildFilterAppendsFilterExtra(t *testing.T) {
	cfg := EndpointConfig{
		TimeField:   "createdDateTime",
		Flavor:      FlavorGeLe,
		FilterExtra: "signInEventTypes/any(t: t eq 'nonInteractiveUser')",
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)

	got := buildFilter(cfg, from, to)
	want := "createdDateTime ge 2026-01-01T00:00:00Z and createdDateTime le 2026-01-01T01:00:00Z and (signInEventTypes/any(t: t eq 'nonInteractiveUser'))"
	if got != want {
		t.Fatalf("buildFilter(+FilterExtra) = %q, want %q", got, want)
	}
}

// TestBuildFirstURLBaseURLOverride verifies that BaseURLOverride replaces the
// default v1.0 service root for the first page (the beta signInEventTypes
// streams need /beta), while the path still carries cfg.Path so workload
// classification is unaffected.
func TestBuildFirstURLBaseURLOverride(t *testing.T) {
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		BaseURLOverride: "https://graph.microsoft.com/beta",
		PageSize:        100,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	raw := buildFirstURL(cfg, from, to)
	if !strings.HasPrefix(raw, "https://graph.microsoft.com/beta/auditLogs/signIns?") {
		t.Fatalf("built URL = %q, want it to start with the beta base + path", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	// Beta prefix must not defeat workload classification (Contains-based).
	if workload := graphclient.ClassifyWorkload(u.Path); workload != graphclient.WorkloadReporting {
		t.Fatalf("ClassifyWorkload(%q) = %q, want %q even on the beta path", u.Path, workload, graphclient.WorkloadReporting)
	}
}

// TestBuildFirstURLOmitsFilterWhenNoServerFilter verifies that an endpoint
// flagged NoServerFilter (e.g. Intune troubleshootingEvents / autopilotEvents,
// which reject a server-side $filter on their time field) gets NO $filter query
// param — the window is bounded client-side in Poll instead. $top still applies,
// and $orderby only when the order is trusted.
func TestBuildFirstURLOmitsFilterWhenNoServerFilter(t *testing.T) {
	cfg := EndpointConfig{
		Path:           "/deviceManagement/autopilotEvents",
		TimeField:      "eventDateTime",
		Flavor:         FlavorGeLe,
		NoServerFilter: true,
		PageSize:       100,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	raw := buildFirstURL(cfg, from, to)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	if got := u.Query().Get("$filter"); got != "" {
		t.Errorf("$filter = %q, want empty (NoServerFilter omits the server-side time filter)", got)
	}
	if got := u.Query().Get("$top"); got != "100" {
		t.Errorf("$top = %q, want 100 (page size still applies)", got)
	}
}

// TestPollClientSideWindowFiltersWhenNoServerFilter verifies that when the
// server-side $filter is omitted (NoServerFilter), Poll drops records outside
// [from, to] client-side — so an event newer than `to` (inside the SafetyLag
// tail) is not emitted early and does not push the watermark past to-SafetyLag,
// and an event older than `from` is not re-emitted.
func TestPollClientSideWindowFiltersWhenNoServerFilter(t *testing.T) {
	rec := telemetrytest.New()
	store := checkpoint.NewStore(t.TempDir())

	cfg := EndpointConfig{
		Path:           "/deviceManagement/troubleshootingEvents",
		TimeField:      "eventDateTime",
		Flavor:         FlavorGeLe,
		NoServerFilter: true,
		SafetyLag:      15 * time.Minute,
		Overlap:        2 * time.Hour,
		Map:            mapByID,
	}
	from := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	inWindow := from.Add(30 * time.Minute)
	beforeWindow := from.Add(-time.Hour)
	afterWindow := to.Add(30 * time.Minute)

	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "before", "eventDateTime": beforeWindow.Format(time.RFC3339)},
			{"id": "in", "eventDateTime": inWindow.Format(time.RFC3339)},
			{"id": "after", "eventDateTime": afterWindow.Format(time.RFC3339)},
		}, "", nil
	})

	cp, err := store.Load("tenant1", cfg.Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	hw, err := Poll(context.Background(), cfg, cp, from, to, fetcher, rec.Emitter(), nil)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}

	logs := rec.LogRecords()
	var ids []string
	for _, l := range logs {
		ids = append(ids, l.Attrs["id"])
	}
	if len(ids) != 1 || ids[0] != "in" {
		t.Fatalf("emitted ids = %v, want exactly [in] (before/after are outside the window)", ids)
	}
	// Watermark must reflect the in-window event, never the after-window one.
	wantHW := inWindow.Add(-cfg.SafetyLag)
	if !hw.Equal(wantHW) {
		t.Errorf("high water = %v, want in-window(%v) - safetyLag = %v", hw, inWindow, wantHW)
	}
}

// TestPollSortsClientSideWhenOrderByUnreliable verifies that for an endpoint
// flagged OrderByReliable=false, Poll sorts the drained window by event time
// before emitting rather than trusting server order, and that the returned
// high-water mark still reflects the true newest (post-sort) event.
func TestPollSortsClientSideWhenOrderByUnreliable(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/identityGovernance/provisioning/logs",
		TimeField:       "activityDateTime",
		Flavor:          FlavorGtLt,
		OrderByReliable: false,
		Map:             mapByID,
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Server returns records out of chronological order.
	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "late", "activityDateTime": base.Add(50 * time.Minute).Format(time.RFC3339)},
			{"id": "early", "activityDateTime": base.Add(5 * time.Minute).Format(time.RFC3339)},
			{"id": "mid", "activityDateTime": base.Add(25 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})

	cp := newCheckpoint("t1", cfg.Path)
	hw, err := Poll(context.Background(), cfg, cp, base, base.Add(time.Hour), fetcher, rec.Emitter(), nil)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}

	logs := rec.LogRecords()
	if len(logs) != 3 {
		t.Fatalf("expected 3 logs, got %d", len(logs))
	}
	gotOrder := []string{logs[0].Attrs["id"], logs[1].Attrs["id"], logs[2].Attrs["id"]}
	wantOrder := []string{"early", "mid", "late"}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("emission order = %v, want %v (client-side sort by event time, not server order)", gotOrder, wantOrder)
		}
	}

	wantHW := base.Add(50 * time.Minute).Add(-DefaultSafetyLag)
	if !hw.Equal(wantHW) {
		t.Fatalf("high water = %v, want %v", hw, wantHW)
	}
}

// TestBuildFirstURLPathMatchesConfigAndClassifiesWorkload documents and
// asserts that Poll's first-page URL carries cfg.Path verbatim, so the
// transport's path-based workload classification (graphclient.
// ClassifyWorkload) routes every request through the correct client-side
// rate limiter without this package doing any limiting itself.
func TestBuildFirstURLPathMatchesConfigAndClassifiesWorkload(t *testing.T) {
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		PageSize:        100,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	raw := buildFirstURL(cfg, from, to)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	if !strings.Contains(u.Path, cfg.Path) {
		t.Fatalf("built URL path = %q, want it to contain EndpointConfig.Path %q", u.Path, cfg.Path)
	}
	if workload := graphclient.ClassifyWorkload(u.Path); workload != graphclient.WorkloadReporting {
		t.Fatalf("ClassifyWorkload(%q) = %q, want %q", u.Path, workload, graphclient.WorkloadReporting)
	}
}

// The collector's declared transport (read by admin and scheduler) must
// agree with the transport on its emitted records.
//
// The engine stamps for itself rather than leaning on the Scheduler's "graph"
// baseline, even though the baseline would produce the same value today. Two
// reasons: the engine is then self-describing (a reader sees its transport here,
// not by tracing back through the composition root), and the value stops
// depending on a default set two packages away that nothing here would notice
// changing.
func TestLogCollectorReportsAndStampsGraphTransport(t *testing.T) {
	rec := telemetrytest.New()
	cfg := EndpointConfig{
		Path:            "/auditLogs/signIns",
		TimeField:       "createdDateTime",
		Flavor:          FlavorGeLe,
		OrderByReliable: true,
		Map:             mapByID,
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	fetcher := pageFetcherFunc(func(_ context.Context, _ string) ([]map[string]any, string, error) {
		return []map[string]any{
			{"id": "a", "createdDateTime": from.Add(10 * time.Minute).Format(time.RFC3339)},
		}, "", nil
	})

	c := NewLogCollector("test.window", time.Minute, 0, "t1", cfg, fetcher, checkpoint.NewStore(t.TempDir()))
	if _, err := c.CollectWindow(context.Background(), from, to, rec.Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow: %v", err)
	}

	logs := rec.LogRecords()
	if len(logs) != 1 {
		t.Fatalf("got %d log records, want 1", len(logs))
	}
	got := logs[0].Attrs[semconv.AttrIngestTransport]
	if got != "graph" {
		t.Errorf("%s = %q, want %q", semconv.AttrIngestTransport, got, "graph")
	}
	if declared := string(collector.TransportOf(c)); declared != got {
		t.Errorf("declared transport = %q, emitted %q", declared, got)
	}
}
