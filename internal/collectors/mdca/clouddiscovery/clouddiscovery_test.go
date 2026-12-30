package clouddiscovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/betaenumtest"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

// The fake Graph client returns an empty page for streams without apps.
type fakeGraph struct {
	bodies map[string]string
	errs   map[string]error
	calls  []string
}

func (f *fakeGraph) RawGet(_ context.Context, url string) ([]byte, error) {
	f.calls = append(f.calls, url)
	if err, ok := f.errs[url]; ok {
		return nil, err
	}
	if body, ok := f.bodies[url]; ok {
		return []byte(body), nil
	}
	if strings.Contains(url, "aggregatedAppsDetails") {
		return []byte(`{"value":[]}`), nil
	}
	return nil, fmt.Errorf("fakeGraph: no body stubbed for %s", url)
}

func (f *fakeGraph) RawGetWithHeaders(ctx context.Context, url string, _ map[string]string) ([]byte, error) {
	return f.RawGet(ctx, url)
}

var _ collectors.GraphClient = (*fakeGraph)(nil)

const streamsURL = betaBaseURL + streamsPath

func appsURL(streamID string) string {
	return betaBaseURL + streamsPath + "/" + streamID + "/aggregatedAppsDetails(period=duration'P30D')"
}

// Expected stream IDs in testdata/streams.json.
var exampleStreamIDs = []string{
	"111111111111111111111111",
	"222222222222222222222222",
	"333333333333333333333333",
	"444444444444444444444444",
	"555555555555555555555555",
	"666666666666666666666666",
}

// Load the synthetic Graph response for the fake client.
func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// The synthetic fixtures follow the live-measured wire shape. Only the first
// stream has apps, and its first page covers 28 categories.
func TestCollectEmitsSixStreamTwinsAndHundredAppTwins(t *testing.T) {
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:                   mustReadFile(t, "testdata/streams.json"),
			appsURL(exampleStreamIDs[0]): mustReadFile(t, "testdata/apps_page1.json"),
			appsURL(exampleStreamIDs[0]) + "?$skip=100": `{"value":[]}`,
		},
	}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	var streamTwins, appTwins []string
	for _, r := range rec.LogRecords() {
		switch r.EventName {
		case eventStream:
			streamTwins = append(streamTwins, r.Attrs["id"])
		case eventApp:
			appTwins = append(appTwins, r.Attrs["id"])
		}
	}
	if len(streamTwins) != 6 {
		t.Fatalf("got %d stream twins, want 6: %v", len(streamTwins), streamTwins)
	}
	for _, want := range exampleStreamIDs {
		found := false
		for _, got := range streamTwins {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing stream twin for id=%s", want)
		}
	}
	if len(appTwins) != 100 {
		t.Fatalf("got %d app twins, want 100", len(appTwins))
	}

	pts := rec.MetricPoints(metricApps)
	total := 0.0
	seenCategories := map[string]bool{}
	for _, p := range pts {
		total += p.Value
		seenCategories[p.Attrs["category"]] = true
	}
	if total != 100 {
		t.Errorf("category buckets sum to %v, want 100", total)
	}
	if len(seenCategories) != 28 {
		t.Errorf("got %d distinct category series, want 28: %v", len(seenCategories), seenCategories)
	}
}

// The app with 355 domains must retain its true count when the list is capped.
func TestDomainsCappedWithTrueCount(t *testing.T) {
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:                   mustReadFile(t, "testdata/streams.json"),
			appsURL(exampleStreamIDs[0]): mustReadFile(t, "testdata/apps_page1.json"),
		},
	}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	var largeApp *telemetrytest.LogRecord
	for _, r := range rec.LogRecords() {
		if r.EventName == eventApp && r.Attrs["id"] == "90020" {
			r := r
			largeApp = &r
			break
		}
	}
	if largeApp == nil {
		t.Fatal("missing app with 355 domains")
	}
	domains := strings.Split(largeApp.Attrs["domains"], ",")
	if len(domains) != maxDomains {
		t.Errorf("capped domains list has %d entries, want %d", len(domains), maxDomains)
	}
	if got := largeApp.Attrs["domain_count"]; got != "355" {
		t.Errorf("domain_count = %q, want \"355\"", got)
	}
	if got := largeApp.Attrs["domains_truncated"]; got != "true" {
		t.Errorf("domains_truncated = %q, want \"true\"", got)
	}
}

// Check every metric label for representative app and stream identifiers,
// names and domains from the fixtures.
func TestNoPerEntityDataLeaksIntoAnyMetricLabel(t *testing.T) {
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:                   mustReadFile(t, "testdata/streams.json"),
			appsURL(exampleStreamIDs[0]): mustReadFile(t, "testdata/apps_page1.json"),
		},
	}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	forbidden := map[string]bool{
		"90020":             true,
		"Example app 20":    true,
		"d1.app1.example":   true,
		exampleStreamIDs[0]: true,
		"Example stream 1":  true,
	}

	for _, name := range rec.MetricNames() {
		for _, p := range rec.MetricPoints(name) {
			for k, v := range p.Attrs {
				if forbidden[v] {
					t.Errorf("metric %s attr %s=%q leaks per-entity data into a metric label", name, k, v)
				}
			}
		}
	}
}

// TestRiskBandBoundaries pins the exact banding edges so an off-by-one in the
// switch is impossible: 3/4 (low/medium) and 6/7 (medium/high) and 8/9
// (high/critical).
func TestRiskBandBoundaries(t *testing.T) {
	cases := []struct {
		score int64
		want  string
	}{
		{1, "low"}, {3, "low"},
		{4, "medium"}, {6, "medium"},
		{7, "high"}, {8, "high"},
		{9, "critical"}, {10, "critical"},
	}
	for _, tc := range cases {
		t.Run(strconv.FormatInt(tc.score, 10), func(t *testing.T) {
			if got := riskBand(tc.score); got != tc.want {
				t.Errorf("riskBand(%d) = %q, want %q", tc.score, got, tc.want)
			}
		})
	}
}

// syntheticStreams builds a two-stream uploadedStreams response: one carries
// anonymizeUserData=false explicitly, the other omits the field entirely —
// exercising both halves of "absent is not false".
const syntheticStreams = `{"value":[
  {"id":"stream-present","displayName":"present","anonymizeUserData":false,"anonymizeMachineData":true,"isSnapshotReport":false,"logFileCount":10},
  {"id":"stream-absent","displayName":"absent","logFileCount":5}
]}`

func TestAbsentIsNotFalse(t *testing.T) {
	g := &fakeGraph{bodies: map[string]string{streamsURL: syntheticStreams}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	var present, absent *telemetrytest.LogRecord
	for _, r := range rec.LogRecords() {
		if r.EventName != eventStream {
			continue
		}
		r := r
		switch r.Attrs["id"] {
		case "stream-present":
			present = &r
		case "stream-absent":
			absent = &r
		}
	}
	if present == nil || absent == nil {
		t.Fatal("expected both synthetic stream twins")
	}
	if got := present.Attrs["anonymize_user_data"]; got != "false" {
		t.Errorf("present stream anonymize_user_data = %q, want \"false\" (wire said false)", got)
	}
	if got := present.Attrs["anonymize_machine_data"]; got != "true" {
		t.Errorf("present stream anonymize_machine_data = %q, want \"true\"", got)
	}
	if _, ok := absent.Attrs["anonymize_user_data"]; ok {
		t.Errorf("absent stream anonymize_user_data = %q, want omitted entirely (wire never carried the key)", absent.Attrs["anonymize_user_data"])
	}
	if _, ok := absent.Attrs["anonymize_machine_data"]; ok {
		t.Error("absent stream anonymize_machine_data present, want omitted")
	}
	if _, ok := absent.Attrs["is_snapshot_report"]; ok {
		t.Error("absent stream is_snapshot_report present, want omitted")
	}

	// The streams metric buckets the stream lacking the field under "unknown",
	// never silently joining "false".
	byBucket := map[string]float64{}
	for _, p := range rec.MetricPoints(metricStreams) {
		byBucket[p.Attrs["is_snapshot_report"]] += p.Value
	}
	if byBucket["false"] != 1 {
		t.Errorf("false bucket = %v, want 1", byBucket["false"])
	}
	if byBucket["unknown"] != 1 {
		t.Errorf("unknown bucket = %v, want 1", byBucket["unknown"])
	}
}

// TestOneStreamAppFetchFailureDoesNotBlockTheOthers pins independent
// degradation: streams and apps degrade independently. One stream's
// aggregatedAppsDetails failing must still emit every stream twin and every
// OTHER stream's apps, with the failure surfaced as a non-nil returned error.
func TestOneStreamAppFetchFailureDoesNotBlockTheOthers(t *testing.T) {
	failingID := exampleStreamIDs[1]
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:                   mustReadFile(t, "testdata/streams.json"),
			appsURL(exampleStreamIDs[0]): mustReadFile(t, "testdata/apps_page1.json"),
		},
		errs: map[string]error{
			appsURL(failingID): errors.New("throttled"),
		},
	}
	rec := telemetrytest.New()

	err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil)
	if err == nil {
		t.Fatal("expected Collect to surface the per-stream fetch failure")
	}

	var streamTwins []string
	appCount := 0
	for _, r := range rec.LogRecords() {
		switch r.EventName {
		case eventStream:
			streamTwins = append(streamTwins, r.Attrs["id"])
		case eventApp:
			appCount++
		}
	}
	if len(streamTwins) != 6 {
		t.Fatalf("got %d stream twins after one stream's app fetch failed, want all 6: %v", len(streamTwins), streamTwins)
	}
	if appCount != 100 {
		t.Fatalf("got %d app twins, want 100 (the other stream's apps must still be emitted)", appCount)
	}
}

// buildAppsPage builds a synthetic aggregatedAppsDetails page JSON body with n
// apps (ids app-<start>..app-<start+n-1>) and an optional nextLink.
func buildAppsPage(start, n int, nextLink string) string {
	var b strings.Builder
	b.WriteString(`{"value":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"app-%d","displayName":"App %d","category":"productivity","riskScore":5}`, start+i, start+i)
	}
	b.WriteString(`]`)
	if nextLink != "" {
		fmt.Fprintf(&b, `,"@odata.nextLink":%q`, nextLink)
	}
	b.WriteString(`}`)
	return b.String()
}

// Two synthetic pages exercise the next link for one of the six streams.
func TestAppPagingFollowsNextLink(t *testing.T) {
	streamID := exampleStreamIDs[2]
	page2URL := appsURL(streamID) + "?$skip=2"
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:        mustReadFile(t, "testdata/streams.json"),
			appsURL(streamID): buildAppsPage(0, 2, page2URL),
			page2URL:          buildAppsPage(2, 3, ""),
		},
	}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	count := 0
	for _, r := range rec.LogRecords() {
		if r.EventName == eventApp {
			count++
		}
	}
	if count != 5 {
		t.Fatalf("got %d app twins across two pages, want 5 (2 + 3)", count)
	}
}

// TestAppsCapAtMaxPerStream pins the load-bearing cap: a stream returning 501
// apps across many synthetic pages yields exactly maxAppsPerStream twins, the
// stream twin and the tenant-wide truncated-count metric both report it, and
// the collector stops paging once the cap is reached (never fetches a page
// past it).
func TestAppsCapAtMaxPerStream(t *testing.T) {
	streamID := exampleStreamIDs[3]
	const pageSize = 100
	const totalApps = maxAppsPerStream + 1 // 501

	bodies := map[string]string{streamsURL: mustReadFile(t, "testdata/streams.json")}
	next := appsURL(streamID)
	remaining := totalApps
	start := 0
	var pageURLs []string
	for remaining > 0 {
		n := pageSize
		if remaining < n {
			n = remaining
		}
		remaining -= n
		var nextLink string
		if remaining > 0 {
			nextLink = fmt.Sprintf("%s?$skip=%d", appsURL(streamID), start+n)
		}
		bodies[next] = buildAppsPage(start, n, nextLink)
		pageURLs = append(pageURLs, next)
		start += n
		next = nextLink
	}

	g := &fakeGraph{bodies: bodies}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	count := 0
	var streamTwin *telemetrytest.LogRecord
	for _, r := range rec.LogRecords() {
		switch r.EventName {
		case eventApp:
			count++
		case eventStream:
			if r.Attrs["id"] == streamID {
				r := r
				streamTwin = &r
			}
		}
	}
	if count != maxAppsPerStream {
		t.Fatalf("got %d app twins, want exactly %d (the cap)", count, maxAppsPerStream)
	}
	if streamTwin == nil {
		t.Fatal("no stream twin for the capped stream")
	}
	if got := streamTwin.Attrs["apps_truncated"]; got != "true" {
		t.Errorf("stream twin apps_truncated = %q, want \"true\"", got)
	}
	if got := streamTwin.Attrs["apps_discovered"]; got != strconv.Itoa(maxAppsPerStream) {
		t.Errorf("stream twin apps_discovered = %q, want %d", got, maxAppsPerStream)
	}

	pts := rec.MetricPoints(metricAppsTruncated)
	if len(pts) != 1 || pts[0].Value != 1 {
		t.Fatalf("apps_truncated metric = %+v, want exactly one point with value 1", pts)
	}

	// The cap must stop the page walk: with 501 apps at 100/page that is 6
	// pages (500 reached exactly on page 5, so page 6 is never requested).
	calledPages := 0
	for _, u := range g.calls {
		for _, pu := range pageURLs {
			if u == pu {
				calledPages++
			}
		}
	}
	const wantPagesCalled = 5 // 5*100 = 500 = the cap, reached without needing page 6
	if calledPages != wantPagesCalled {
		t.Errorf("fetched %d pages for the capped stream, want %d (paging must stop once the cap is reached)", calledPages, wantPagesCalled)
	}
}

func TestCloudDiscoveryCategoryMatchesBetaSnapshot(t *testing.T) {
	betaenumtest.Check(t, "../../../..", "microsoft.graph.security.appCategory", slices.Collect(maps.Keys(categoryEnum)), nil)
}

// TestUnknownCategoryStillEmitsAndReports pins the report-only half of the
// wirecheck contract: a category outside the known set must never drop the
// app (it still becomes the twin's and the metric's category value), while
// wirecheck counts the anomaly.
func TestUnknownCategoryStillEmitsAndReports(t *testing.T) {
	body := `{"value":[{"id":"app-x","displayName":"Xapp","category":"quantumComputing","riskScore":2}]}`
	streamID := exampleStreamIDs[4]
	g := &fakeGraph{
		bodies: map[string]string{
			streamsURL:        mustReadFile(t, "testdata/streams.json"),
			appsURL(streamID): body,
		},
	}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	var twin *telemetrytest.LogRecord
	for _, r := range rec.LogRecords() {
		if r.EventName == eventApp && r.Attrs["id"] == "app-x" {
			r := r
			twin = &r
			break
		}
	}
	if twin == nil {
		t.Fatal("unknown-category app was dropped, want it still emitted")
	}
	if got := twin.Attrs["category"]; got != "quantumComputing" {
		t.Errorf("category = %q, want \"quantumComputing\"", got)
	}

	found := false
	for _, p := range rec.MetricPoints(metricApps) {
		if p.Attrs["category"] == "quantumComputing" {
			found = true
		}
	}
	if !found {
		t.Error("unknown category did not reach the metric — report-only means it must still count")
	}

	unexpected := rec.MetricPoints(wirecheck.MetricUnexpected)
	if len(unexpected) == 0 {
		t.Error("wirecheck did not report the unknown category")
	}
}

func TestCollectSurfacesStreamsFetchError(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{streamsURL: errors.New("boom")}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err == nil {
		t.Fatal("expected Collect to surface the streams fetch error")
	}
}

func TestNameIntervalPermissionsExperimental(t *testing.T) {
	c := New(&fakeGraph{}, nil)
	if c.Name() != "mdca.cloud_discovery" {
		t.Errorf("Name = %q", c.Name())
	}
	if c.DefaultInterval() <= 0 {
		t.Errorf("DefaultInterval = %v, want positive", c.DefaultInterval())
	}
	perms := c.RequiredPermissions()
	if len(perms) != 1 || perms[0] != "CloudApp-Discovery.Read.All" {
		t.Errorf("RequiredPermissions = %v, want [CloudApp-Discovery.Read.All]", perms)
	}
	if !c.Experimental() {
		t.Error("Experimental() = false, want true (genuine Graph beta surface)")
	}
}

func TestCollectSkipsUnparseableStreamAndEmitsTheRest(t *testing.T) {
	g := &fakeGraph{bodies: map[string]string{
		streamsURL: `{"value":[
			"not-an-object",
			{"id":"stream-1","displayName":"Main","isSnapshotReport":false,"logFileCount":2}
		]}`,
	}}
	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	err := New(g, logger).Collect(context.Background(), rec.Emitter(), outcomes)
	if err != nil {
		t.Fatalf("Collect = %v, want nil when an uploadedStream fails to decode", err)
	}

	if pts := rec.MetricPoints(metricStreams); len(pts) != 1 || pts[0].Value != 1 {
		t.Fatalf("metricStreams points = %+v, want 1 point with value 1", pts)
	}
	var twins int
	for _, r := range rec.LogRecords() {
		if r.EventName == eventStream && r.Attrs["id"] == "stream-1" {
			twins++
		}
	}
	if twins != 1 {
		t.Fatalf("stream-1 twins = %d, want 1", twins)
	}
	if !strings.Contains(logBuf.String(), "level=WARN") {
		t.Errorf("expected WARN log for unparseable stream, got: %s", logBuf.String())
	}

	snapshot := outcomes.Snapshot()
	want := recordoutcome.Counts{Fetched: 2, Mapped: 1, Emitted: 1, Errored: 1}
	if snapshot.Counts != want {
		t.Fatalf("counts = %+v, want %+v", snapshot.Counts, want)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	summary := snapshot.Summarize(err, false)
	if summary.Result != recordoutcome.ResultPartial || summary.Cause != recordoutcome.CauseDecodeError {
		t.Fatalf("summary = %+v, want partial/decode_error", summary)
	}
}
