package detectedapps

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

type fakeGraph struct {
	bodies map[string]string
	errs   map[string]error
}

func (f *fakeGraph) RawGet(ctx context.Context, url string) ([]byte, error) {
	return f.RawGetWithHeaders(ctx, url, nil)
}

func (f *fakeGraph) RawGetWithHeaders(_ context.Context, url string, _ map[string]string) ([]byte, error) {
	if err, ok := f.errs[url]; ok {
		return nil, err
	}
	b, ok := f.bodies[url]
	if !ok {
		return nil, errors.New("no canned body for " + url)
	}
	return []byte(b), nil
}

var _ collectors.GraphClient = (*fakeGraph)(nil)

const listURL = "https://graph.microsoft.com/v1.0/deviceManagement/detectedApps"

// liveDetectedAppsPage is a VERBATIM first page of
// GET /deviceManagement/detectedApps read as graph2otel-poller against the
// m7kni tenant `[live-measured 2026-07-17, #165]`. It is the collector's own
// exact query (the engine requests the largest page size via a Prefer header,
// not a query param, so the first-page URL is the bare endpoint; Graph paged it
// at $top=5, hence the @odata.nextLink).
//
// It is pinned, not hand-written, so the wire shape stays honest: every field
// name (displayName, platform, deviceCount) the mapper reads is present exactly
// as Graph spells it, alongside the fields it deliberately ignores (publisher,
// sizeInByte, version, id) — a docs-derived fixture is what let "platform" get
// invented on the wrong resource (#142). Trimmed of nothing.
//
// The live top-of-catalog carries NONE of defaultAllowedApps: the first five
// rows are long-tail consumer apps ("Pizza Plus", 1Blocker, 23andMe,
// 50onPaletteServer), which is exactly why the allow-list promotion path can
// only be exercised by the synthetic fixtures below — no live row matches it —
// while catalog_size counts every row regardless.
const liveDetectedAppsPage = `{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#deviceManagement/detectedApps",
  "@odata.count": 1115,
  "@odata.nextLink": "https://graph.microsoft.com/v1.0/deviceManagement/detectedApps?$top=5&$skip=5",
  "value": [
    {
      "deviceCount": 1,
      "displayName": "\"Pizza Plus\"",
      "id": "004d72f9549b60ec78f335983adae52bfae6e116d5b57d50c25dbe87f5bcfe50",
      "platform": "ios",
      "publisher": "",
      "sizeInByte": 0,
      "version": "9 (12.1)"
    },
    {
      "deviceCount": 1,
      "displayName": "1Blocker",
      "id": "25970763056e35c86bc478ed4f622109958ade693c1bcd3d07adc3ea1d299c8c",
      "platform": "macOS",
      "publisher": "",
      "sizeInByte": 0,
      "version": "6.5.3"
    },
    {
      "deviceCount": 1,
      "displayName": "1Blocker",
      "id": "f5303158d1794b08316e956c9014da014d75c745afe9304ff9664e4885723d10",
      "platform": "ios",
      "publisher": "",
      "sizeInByte": 0,
      "version": "1352 (6.5.3)"
    },
    {
      "deviceCount": 1,
      "displayName": "23andMe",
      "id": "4b86f95be87b26cacf5cf393e15515da64cd4f316621450e70e862f302593559",
      "platform": "ios",
      "publisher": "",
      "sizeInByte": 0,
      "version": "115.27.0 (15.27.0)"
    },
    {
      "deviceCount": 1,
      "displayName": "50onPaletteServer",
      "id": "bc1ba865da5b79a600c574e8a1c63b187db8851a56e9edd150f805746ff993d5",
      "platform": "macOS",
      "publisher": "",
      "sizeInByte": 0,
      "version": "1.1.0"
    }
  ]
}`

// TestCollectEmitsDeviceCountForEveryAppGroupedByPlatform is the shape after
// #235 retired this collector's allow-list.
//
// The list was a standing guess about which eight applications mattered, and on
// a real tenant it answered "none of them" — the live top-of-catalog capture in
// this package promotes ZERO series, because nobody's catalog leads with Chrome
// and Slack. Every other row was counted toward catalog_size and otherwise
// discarded, so the collector could say how many apps existed and never which.
//
// The catalog is genuinely unbounded (one row per app/version/platform ever
// seen), so it still needs a ceiling — it just gets the central one now, which
// keeps the top N BY DEVICE COUNT and folds the rest into app_name="other"
// rather than deciding in advance and dropping the evidence.
func TestCollectEmitsDeviceCountForEveryAppGroupedByPlatform(t *testing.T) {
	body := `{"value":[
	  {"id":"1","displayName":"Google Chrome","version":"120.0","deviceCount":50,"platform":"windows"},
	  {"id":"2","displayName":"google chrome","version":"121.0","deviceCount":25,"platform":"windows"},
	  {"id":"3","displayName":"Google Chrome","version":"120.0","deviceCount":10,"platform":"macOS"},
	  {"id":"4","displayName":"Totally Unlisted Bespoke App","version":"1.0","deviceCount":9999,"platform":"windows"},
	  {"id":"5","displayName":"Slack","version":"4.36","deviceCount":7,"platform":"windows"}
	]}`
	g := &fakeGraph{bodies: map[string]string{listURL: body}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	got := map[string]float64{}
	for _, p := range rec.MetricPoints(deviceCountMetric) {
		got[p.Attrs["app_name"]+"/"+p.Attrs["platform"]] = p.Value
	}

	// The two Chrome/windows rows (case-insensitive match) collapse into one
	// bucket summed across versions.
	if got["Google Chrome/windows"] != 75 {
		t.Errorf("Google Chrome/windows = %v, want 75", got["Google Chrome/windows"])
	}
	if got["Google Chrome/macOS"] != 10 {
		t.Errorf("Google Chrome/macOS = %v, want 10", got["Google Chrome/macOS"])
	}
	if got["Slack/windows"] != 7 {
		t.Errorf("Slack/windows = %v, want 7", got["Slack/windows"])
	}
	// The formerly-unlisted app is the point: it is the biggest install in the
	// tenant at 9,999 devices, and the allow-list threw it away.
	if got["Totally Unlisted Bespoke App/windows"] != 9999 {
		t.Errorf("Totally Unlisted Bespoke App/windows = %v, want 9999 — an app absent from "+
			"the retired allow-list is exactly the data #235 stopped discarding",
			got["Totally Unlisted Bespoke App/windows"])
	}
	if len(got) != 4 {
		t.Errorf("want 4 buckets (every distinct app/platform pair), got %d: %v", len(got), got)
	}
}

func TestCollectEmitsCatalogSizeForEveryEntry(t *testing.T) {
	body := `{"value":[
	  {"id":"1","displayName":"Google Chrome","deviceCount":50,"platform":"windows"},
	  {"id":"2","displayName":"Totally Unlisted Bespoke App","deviceCount":9999,"platform":"windows"},
	  {"id":"3","displayName":"Another Unlisted App","deviceCount":3,"platform":"ios"}
	]}`
	g := &fakeGraph{bodies: map[string]string{listURL: body}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	points := rec.MetricPoints(catalogSizeMetric)
	if len(points) != 1 {
		t.Fatalf("want exactly 1 catalog_size point, got %d", len(points))
	}
	if points[0].Value != 3 {
		t.Errorf("catalog_size = %v, want 3", points[0].Value)
	}
	if len(points[0].Attrs) != 0 {
		t.Errorf("catalog_size must carry no labels, got %v", points[0].Attrs)
	}
}

// TestCollectEmitsLiveCatalogEndToEnd drives the one real capture this package
// has through the full Collect path into a Recorder, rather than a hand-built
// success body.
//
// It is also the before/after for #235. This exact capture used to promote ZERO
// device_count series — every row it contains (7-Zip, AMD Software,
// 50onPaletteServer) was absent from the allow-list, so the collector reported a
// catalog size and not one thing in it. Now every row becomes a series, and the
// central limiter is what bounds them.
func TestCollectEmitsLiveCatalogEndToEnd(t *testing.T) {
	g := &fakeGraph{bodies: map[string]string{
		listURL: liveDetectedAppsPage,
		// GetAllValues follows @odata.nextLink verbatim; terminate the walk with
		// an empty continuation so the collector sees exactly the captured page.
		listURL + "?$top=5&$skip=5": `{"value":[]}`,
	}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	catalog := rec.MetricPoints(catalogSizeMetric)
	if len(catalog) != 1 {
		t.Fatalf("want exactly 1 catalog_size point, got %d", len(catalog))
	}
	if catalog[0].Value != 5 {
		t.Errorf("catalog_size = %v, want 5 (the captured page's rows)", catalog[0].Value)
	}
	if len(catalog[0].Attrs) != 0 {
		t.Errorf("catalog_size must carry no labels, got %v", catalog[0].Attrs)
	}

	if pts := rec.MetricPoints(deviceCountMetric); len(pts) != 5 {
		t.Errorf("device_count = %d series, want 5 — one per live catalog row. Zero here was "+
			"the old allow-list behavior: a collector that could say how many apps the tenant "+
			"had and never which ones.", len(pts))
	}
}

func TestCollectSkipsUnparseableEntriesWithoutFailing(t *testing.T) {
	body := `{"value":[
	  {"id":"1","displayName":"Slack","deviceCount":5,"platform":"windows"},
	  "not an object"
	]}`
	g := &fakeGraph{bodies: map[string]string{listURL: body}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect should tolerate one bad entry, got: %v", err)
	}
	got := map[string]float64{}
	for _, p := range rec.MetricPoints(deviceCountMetric) {
		got[p.Attrs["app_name"]] = p.Value
	}
	if got["Slack"] != 5 {
		t.Errorf("Slack = %v, want 5", got["Slack"])
	}
}

func TestCollectGracefulOn403(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{
		listURL: errors.New("graphclient: GET " + listURL + ": status 403: {\"error\":{\"code\":\"Authorization_RequestDenied\"}}"),
	}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Errorf("Collect should swallow a 403 as skip-and-log, got: %v", err)
	}
	if len(rec.MetricNames()) != 0 {
		t.Errorf("no metrics should be emitted on a 403, got %v", rec.MetricNames())
	}
}

func TestCollectSurfacesNon4xxError(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{
		listURL: errors.New("graphclient: GET " + listURL + ": status 500: server error"),
	}}
	rec := telemetrytest.New()
	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err == nil {
		t.Error("a 500 should surface as a collector error, not be swallowed")
	}
}

func TestNameIntervalAndPermissions(t *testing.T) {
	c := New(&fakeGraph{}, nil)
	if c.Name() != "intune.detected_apps" {
		t.Errorf("Name = %q", c.Name())
	}
	if got := c.RequiredPermissions(); len(got) != 1 || got[0] != "DeviceManagementManagedDevices.Read.All" {
		t.Errorf("RequiredPermissions = %v", got)
	}
	if c.DefaultInterval() <= 0 {
		t.Error("DefaultInterval must be positive")
	}
}

func TestCollectDetectedAppsBeyondThousandPages(t *testing.T) {
	const pages = 1001
	g := &fakeGraph{bodies: map[string]string{}}
	pageURL := listURL
	for i := range pages {
		var row string
		switch i {
		case 0:
			row = `{"id":"row-0","displayName":"Example App","deviceCount":2,"platform":"windows"}`
		case 1:
			row = `{"id":"row-1","displayName":"example app","deviceCount":3,"platform":"windows"}`
		case 2:
			row = `"not an object"`
		case 3:
			row = `{"id":"row-3","displayName":"   ","deviceCount":4,"platform":"windows"}`
		case 4:
			row = `{"id":"row-4","displayName":"Second App","deviceCount":1,"platform":"macOS"}`
		default:
			row = fmt.Sprintf(`{"id":"row-%d","displayName":"EXAMPLE APP","deviceCount":1,"platform":"windows"}`, i)
		}
		if i+1 == pages {
			g.bodies[pageURL] = `{"value":[` + row + `]}`
			break
		}
		next := fmt.Sprintf("%s?$skiptoken=page-%d", listURL, i+1)
		g.bodies[pageURL] = fmt.Sprintf(`{"value":[%s],"@odata.nextLink":%q}`, row, next)
		pageURL = next
	}

	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()
	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), outcomes); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	catalog := rec.MetricPoints(catalogSizeMetric)
	if len(catalog) != 1 || catalog[0].Value != pages {
		t.Fatalf("catalog_size = %+v, want single point of %d", catalog, pages)
	}

	got := map[string]float64{}
	for _, p := range rec.MetricPoints(deviceCountMetric) {
		got[p.Attrs["app_name"]+"/"+p.Attrs["platform"]] = p.Value
	}
	// First-seen spelling ("Example App") is preserved across all case variants:
	// 2 (page 0) + 3 (page 1) + 996 (pages 5..1000) = 1001.
	if got["Example App/windows"] != 1001 {
		t.Errorf("Example App/windows = %v, want 1001 (got %v)", got["Example App/windows"], got)
	}
	if got["Second App/macOS"] != 1 {
		t.Errorf("Second App/macOS = %v, want 1", got["Second App/macOS"])
	}
	if len(got) != 2 {
		t.Errorf("device_count buckets = %v, want 2", got)
	}

	snap := outcomes.Snapshot()
	if err := snap.Validate(); err != nil {
		t.Fatalf("outcomes.Validate() = %v", err)
	}
	if snap.Counts.Fetched != pages || snap.Counts.Emitted != pages-1 || snap.Counts.Errored != 1 {
		t.Errorf("outcomes = %+v, want fetched=%d emitted=%d errored=1", snap.Counts, pages, pages-1)
	}
}

func TestCollectDetectedAppsPageTwoFailureEmitsNoGauges(t *testing.T) {
	const second = listURL + "?$skiptoken=page-2"
	gone := errors.New("page 2 unavailable")
	g := &fakeGraph{
		bodies: map[string]string{
			listURL: `{"value":[{"id":"row-1","displayName":"Example App","deviceCount":5,"platform":"windows"},{"id":"row-2","displayName":"Second App","deviceCount":2,"platform":"macOS"},"not an object"],"@odata.nextLink":"` + second + `"}`,
		},
		errs: map[string]error{second: gone},
	}

	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()
	err := New(g, nil).Collect(context.Background(), rec.Emitter(), outcomes)
	if !errors.Is(err, gone) {
		t.Fatalf("Collect error = %v, want %v", err, gone)
	}
	if pts := rec.MetricPoints(deviceCountMetric); len(pts) != 0 {
		t.Errorf("published partial device_count gauge: %+v", pts)
	}
	if pts := rec.MetricPoints(catalogSizeMetric); len(pts) != 0 {
		t.Errorf("published partial catalog_size gauge: %+v", pts)
	}
	snap := outcomes.Snapshot()
	if err := snap.Validate(); err != nil {
		t.Fatalf("outcomes.Validate() = %v", err)
	}
	wantCounts := recordoutcome.Counts{Fetched: 3, Errored: 3}
	if snap.Counts != wantCounts {
		t.Errorf("outcomes = %+v, want %+v", snap.Counts, wantCounts)
	}
	if summary := snap.Summarize(err, false); summary.Result != recordoutcome.ResultFailure || summary.Cause != recordoutcome.CauseSourceError {
		t.Errorf("summary = %+v, want failure/source_error", summary)
	}
}
