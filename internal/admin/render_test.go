package admin

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"golang.org/x/net/html"
)

// renderString renders s to HTML and fails the test on any template error.
func renderString(t *testing.T, s Status) string {
	t.Helper()
	var b strings.Builder
	if err := render(&b, pageModel{Status: s}); err != nil {
		t.Fatalf("render: %v", err)
	}
	return b.String()
}

// TestRender_RefreshMs asserts the configurable auto-refresh interval is
// rendered into the page (and consumed by the poll loop).
func TestRender_RefreshMs(t *testing.T) {
	body := renderString(t, Status{Service: ServiceInfo{Version: "0.1.0"}, Health: healthHealthy, RefreshMs: 3000})
	i := strings.Index(body, "__refreshMs")
	if i < 0 || !strings.Contains(body[i:i+40], "3000") {
		t.Fatalf("refresh interval 3000 not rendered into page")
	}
}

// TestRender_TabbedShellAndLayout locks the fleet-aligned single-page shell:
// tabs, theme toggle, pause/resume, disconnect banner, freshness ticker, the
// ~90%-viewport wide collectors table, and throttle-headroom placed ABOVE the
// collector tables (#206).
func TestRender_TabbedShellAndLayout(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"}, Health: healthHealthy,
		Tenants: []TenantStatus{{
			TenantID:     "t-a",
			EnabledCount: 1,
			Collectors:   []CollectorStatus{{Name: "devices", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300}},
			RateLimits:   []RateLimitStatus{{Workload: "graph", LimitPerSec: 10, Burst: 20, Tokens: 15, HeadroomPct: 75}},
		}},
	}
	body := renderString(t, s)
	for _, want := range []string{
		`data-tab="overview"`, `data-tab="collectors"`,
		`id="themeToggle"`, `id="pauseBtn"`, `id="staleBanner"`, `id="tabs"`,
		"graph2otel-theme", `class="wide"`, "Throttle headroom",
		"function showTab", "function toggleTheme", "function refresh",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	// Throttle headroom must appear before the collectors table (top of page).
	if ti, ci := strings.Index(body, "Throttle headroom"), strings.Index(body, `data-tab="collectors"`); ti < 0 || ci < 0 || ti > ci {
		t.Errorf("throttle headroom (%d) should precede the collectors tab (%d)", ti, ci)
	}
}

func TestRender_ZeroCollectors(t *testing.T) {
	// A minimal snapshot with no tenants must still render a complete page.
	s := Status{
		Service:     ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:      healthHealthy,
		GeneratedAt: "2026-07-16T12:00:00Z",
	}
	body := renderString(t, s)
	for _, want := range []string{"<html", "graph2otel", "No tenants configured", "healthy", "0.1.0"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

func TestRender_ReadinessAndStartupFailureAreServerRenderedAndRefreshable(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthDegraded,
		Readiness: ReadinessStatus{
			Ready:             false,
			State:             readinessNoWorkingTenants,
			ConfiguredTenants: 1,
			WorkingTenants:    0,
			SuccessfulTenants: 0,
			Reason:            "no configured tenant has working collectors",
		},
		Tenants: []TenantStatus{{
			TenantID: "tenant-bad",
			StartupFailure: &TenantStartupFailure{
				Code:   StartupFailureGraphClientInitialization,
				Reason: "graph client initialization failed",
			},
		}},
	}
	body := renderString(t, s)
	for _, want := range []string{
		`id="readinessBadge"`,
		`id="ruReadiness"`,
		"no working tenants",
		"no configured tenant has working collectors",
		"graph client initialization failed",
		`d.readiness`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing readiness/startup failure marker %q", want)
		}
	}
}

func TestRender_MultiTenantWithSkipReasons(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24", Uptime: "5m0s"},
		Health:  healthDegraded,
		HealthReasons: []string{
			`tenant "t-a" collector "devices": last run failed`,
		},
		Tenants: []TenantStatus{
			{
				TenantID:     "t-a",
				EnabledCount: 1,
				FailingCount: 1,
				Collectors: []CollectorStatus{
					{
						Name: "devices", Enabled: true, HasRun: true, LastSuccess: false,
						IntervalSec: 3600, Runs: 4, Failures: 1, ConsecutiveFailures: 1,
						LastError: "boom", NextRunInSec: 120, NextRunIn: "2m0s",
						Staleness: "1m0s", LastDurationMs: 42,
						DurationMsSeries: []int64{40, 44, 42}, OutcomeSeries: []bool{true, true, false},
					},
				},
			},
			{
				TenantID:     "t-b",
				EnabledCount: 1,
				PendingCount: 1,
				SkippedCount: 3,
				Collectors: []CollectorStatus{
					{Name: "signins", Enabled: true, HasRun: false, IntervalSec: 300},
					{Name: "riskyusers", SkipReason: "requires entra_p2", SkipCategory: skipCatLicense},
					{Name: "auditbeta", SkipReason: "beta; enable explicitly to opt in", SkipCategory: skipCatExperimental},
					{Name: "signins_off", SkipReason: "disabled by config", SkipCategory: skipCatDisabled},
				},
			},
		},
		GeneratedAt: "2026-07-16T12:00:00Z",
	}
	body := renderString(t, s)

	wants := []string{
		"t-a", "t-b", // both tenants
		"devices", "signins", "riskyusers", "auditbeta", "signins_off",
		"requires entra_p2", "beta; enable explicitly to opt in", "disabled by config",
		skipCatLicense, skipCatExperimental, skipCatDisabled, // category badge labels
		"last run failed",                                // health reason rendered in the reasons bar
		"<svg class=\"spark\"", `<span class="outcome">`, // sparkline + outcome strip
		"2m0s",     // next-run
		"failing",  // failing state badge
		"starting", // pending state badge
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

// A covered-but-off collector must render as "collected via <twin>", never as a
// bare "disabled"/gap; a genuinely-off collector still reads "skipped"; and an
// enabled collector shows its ingest transport (#178 Part A).
func TestRender_TransportAndCoverage(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t", EnabledCount: 1, SkippedCount: 2,
			Collectors: []CollectorStatus{
				// enabled, ingesting over blob (a source=blob collector).
				{Name: "entra.directory_audits", Enabled: true, HasRun: true, LastSuccess: true,
					IntervalSec: 300, Runs: 3, Transport: "blob"},
				// off, but covered by a registered blob twin -> not a gap.
				{Name: "entra.signins.non_interactive", Enabled: false,
					SkipReason: "beta; enable explicitly to opt in", SkipCategory: skipCatExperimental,
					CoveredBy: &Coverage{Collector: "entra.signins.non_interactive.blob", Transport: "blob"}},
				// off, no covering twin -> honest gap.
				{Name: "entra.identityprotection", Enabled: false,
					SkipReason: "requires entra_p2", SkipCategory: skipCatLicense},
			},
		}},
		GeneratedAt: "2026-07-16T12:00:00Z",
	}
	body := renderString(t, s)

	wants := []string{
		"via blob",                           // enabled row transport chip
		"collected via",                      // covered row copy
		"entra.signins.non_interactive.blob", // named twin
		"polled form off by design",          // covered secondary note
		"covered",                            // covered badge
		"skipped &mdash; requires entra_p2",  // genuine gap still reads "skipped"
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	// The covered collector must NOT be dressed as a plain skip.
	if strings.Contains(body, "skipped &mdash; beta; enable explicitly to opt in") {
		t.Errorf("covered collector rendered as a bare skip; should read 'collected via'")
	}
}

func TestRender_AvailabilityBadgesCoverEveryBoundedStateAndGenericReason(t *testing.T) {
	cases := []struct {
		state availability.State
		class string
		glyph string // sprite id: every state carries a shape or icon, never color alone
	}{
		{availability.StateDisabled, "muted", "s-ring"},
		{availability.StateBlocked, "err", "i-prohibit"},
		{availability.StateCovered, "info", "i-arrows-split"},
		{availability.StateStarting, "pending", "s-ring"},
		{availability.StateHealthyEmpty, "ok", "s-circle"},
		{availability.StateHealthy, "ok", "s-circle"},
		{availability.StateLimited, "warn", "i-warning"},
		{availability.StateDegraded, "warn", "i-warning"},
		{availability.StateFailed, "err", "i-warning-circle"},
		{availability.StateStartupFailed, "err", "i-warning-circle"},
	}
	rows := make([]CollectorStatus, 0, len(cases))
	for _, tc := range cases {
		rows = append(rows, CollectorStatus{
			Name:      "collector." + string(tc.state),
			Enabled:   tc.state != availability.StateDisabled && tc.state != availability.StateCovered,
			Transport: string(telemetry.TransportGraph),
			Availability: &CollectorAvailability{
				State:       tc.state,
				Reason:      availability.Reason("future_bounded_reason"),
				Transport:   telemetry.TransportGraph,
				Limitations: []availability.Limitation{"bounded_capability"},
			},
		})
	}
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID:   "tenant-a",
			Collectors: rows,
		}},
	})

	for _, tc := range cases {
		want := fmt.Sprintf(`class="badge %s" data-state="%s"><svg class="gl" aria-hidden="true"><use href="#%s"/></svg>%s</span>`, tc.class, tc.state, tc.glyph, formatToken(tc.state))
		if !strings.Contains(body, want) {
			t.Errorf("page missing bounded %q state badge %q", tc.state, want)
		}
	}
	if got := strings.Count(body, "future bounded reason"); got < len(cases) {
		t.Errorf("generic bounded reason rendered %d times, want at least %d", got, len(cases))
	}
	if !strings.Contains(body, "bounded capability") {
		t.Errorf("page missing typed availability limitation")
	}
	if !strings.Contains(body, `title="resolved collector transport"`) {
		t.Errorf("page missing resolved collector transport title")
	}
	if strings.Contains(body, `title="ingest transport"`) {
		t.Errorf("canonical availability page labels collector transport as ingest transport")
	}
}

func TestRender_CanonicalCoveredShowsResolvedAndCoveringTransports(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "tenant-a",
			Collectors: []CollectorStatus{{
				Name:      "covered-peer",
				Enabled:   false,
				Transport: string(telemetry.TransportGraph),
				Availability: &CollectorAvailability{
					State:     availability.StateCovered,
					Reason:    availability.ReasonCoveredByAlternative,
					Transport: telemetry.TransportGraph,
				},
				CoveredBy: &Coverage{
					Collector: "blob-twin",
					Transport: string(telemetry.TransportBlob),
				},
			}},
		}},
	})

	for _, want := range []string{
		`title="resolved collector transport">via graph</span>`,
		`collected via <code>blob-twin</code>`,
		`title="covering collector transport">(blob)</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("server-rendered covered row missing %q", want)
		}
	}
	// The template also carries the refresh renderer. One occurrence belongs
	// to the server row and one to collectorRow's covered branch; the existing
	// active and skipped refresh branches contribute the other two.
	if got := strings.Count(body, "resolved collector transport"); got < 4 {
		t.Errorf("resolved collector transport markers = %d, want server and all refresh branches", got)
	}
	if !strings.Contains(body, "'covering collector transport'") {
		t.Errorf("refresh-rendered covered row lacks a distinct covering collector transport label")
	}
}

// A registered collector's durable checkpoint state renders inline under its
// name: a window poller shows watermark + staleness (+ seen/job); a blob
// consumer shows byte offset + blobs + newest hour (#178 Part B).
func TestRender_CheckpointState(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t", EnabledCount: 2,
			Collectors: []CollectorStatus{
				{Name: "entra.signins", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300, Runs: 3,
					Transport: "graph", State: &CollectorState{
						Kind: "window", Watermark: "2026-07-19T12:00:00Z", StalenessSec: 300, Staleness: "5m0s",
						SeenIDs: 4, InFlightJob: "job-1",
					}},
				{Name: "entra.signins.blob", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300, Runs: 3,
					Transport: "blob", State: &CollectorState{
						Kind: "blob", ByteOffset: 4096, BlobsTracked: 2, NewestBlob: "h=05/x.json",
					}},
			},
		}},
		GeneratedAt: "2026-07-19T12:00:00Z",
	}
	body := renderString(t, s)

	wants := []string{
		"watermark 2026-07-19T12:00:00Z", // window watermark
		"5m0s behind",                    // window staleness
		"4 seen",                         // window seen-ids
		"job-1",                          // in-flight job id
		"cursor 4096B",                   // blob byte offset
		"2 blobs",                        // blob count
		"newest",                         // newest-hour label
		"h=05/x.json",                    // newest blob name
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

// A tenant with RateLimits renders the throttle-headroom panel; a tenant with
// none renders no panel at all (#85).
func TestRender_ThrottleHeadroomPanel(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{
			{
				TenantID: "t-a", EnabledCount: 1,
				Collectors: []CollectorStatus{{Name: "c", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300}},
				RateLimits: []RateLimitStatus{
					{Workload: "reporting", LimitPerSec: 0.5, Burst: 5, Tokens: 2.5, HeadroomPct: 50},
				},
			},
			{
				TenantID: "t-idle", EnabledCount: 1,
				Collectors: []CollectorStatus{{Name: "c", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300}},
			},
		},
		GeneratedAt: "2026-07-19T12:00:00Z",
	}
	body := renderString(t, s)
	for _, want := range []string{"Throttle headroom", "reporting", "50%"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	// The idle tenant contributes no second panel: exactly one "Throttle headroom".
	if n := strings.Count(body, "Throttle headroom"); n != 1 {
		t.Errorf("Throttle headroom panels = %d, want 1 (idle tenant renders none)", n)
	}
}

func TestRender_ThrottleHeadroomGlyphs(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t-a", EnabledCount: 1,
			Collectors: []CollectorStatus{{Name: "c", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300}},
			RateLimits: []RateLimitStatus{
				{Workload: "ok-high", LimitPerSec: 1, Burst: 10, Tokens: 10, HeadroomPct: 100},
				{Workload: "ok-edge", LimitPerSec: 1, Burst: 10, Tokens: 6.01, HeadroomPct: 60.1},
				{Workload: "warn-top", LimitPerSec: 1, Burst: 10, Tokens: 6, HeadroomPct: 60},
				{Workload: "warn-low", LimitPerSec: 1, Burst: 10, Tokens: 2, HeadroomPct: 20},
				{Workload: "crit-edge", LimitPerSec: 1, Burst: 10, Tokens: 1.99, HeadroomPct: 19.9},
				{Workload: "crit-zero", LimitPerSec: 1, Burst: 10, Tokens: 0, HeadroomPct: 0},
			},
		}},
		GeneratedAt: "2026-07-19T12:00:00Z",
	}
	body := renderString(t, s)
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	var rows []*html.Node
	var findRows func(*html.Node)
	findRows = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "table" && htmlHasClass(n, "rl") {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				if c.Type == html.ElementNode && c.Data == "tbody" {
					for r := c.FirstChild; r != nil; r = r.NextSibling {
						if r.Type == html.ElementNode && r.Data == "tr" {
							rows = append(rows, r)
						}
					}
				}
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findRows(c)
		}
	}
	findRows(doc)

	want := []struct {
		workload string
		cls      string
		glyph    string
		text     string
	}{
		{workload: "ok-high", cls: "hr-ok", glyph: "", text: "100%"},
		{workload: "ok-edge", cls: "hr-ok", glyph: "", text: "60%"},
		{workload: "warn-top", cls: "hr-warn", glyph: "#i-warning", text: "60%"},
		{workload: "warn-low", cls: "hr-warn", glyph: "#i-warning", text: "20%"},
		{workload: "crit-edge", cls: "hr-err", glyph: "#i-warning-circle", text: "20%"},
		{workload: "crit-zero", cls: "hr-err", glyph: "#i-warning-circle", text: "0%"},
	}
	if len(rows) != len(want) {
		t.Fatalf("throttle row count = %d, want %d", len(rows), len(want))
	}

	for i, w := range want {
		var cells []*html.Node
		for c := rows[i].FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "td" {
				cells = append(cells, c)
			}
		}
		if len(cells) != 6 {
			t.Fatalf("row %d cell count = %d, want 6", i, len(cells))
		}
		if got := htmlText(cells[0]); got != w.workload {
			t.Errorf("row %d workload = %q, want %q", i, got, w.workload)
		}
		hrCell := cells[4]
		if !htmlHasClass(hrCell, w.cls) {
			cls, _ := htmlAttr(hrCell, "class")
			t.Errorf("row %d (%s) class = %q, want %s", i, w.workload, cls, w.cls)
		}
		if got := htmlText(hrCell); got != w.text {
			t.Errorf("row %d (%s) text = %q, want %q", i, w.workload, got, w.text)
		}
		var svg *html.Node
		for c := hrCell.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "svg" {
				svg = c
				break
			}
		}
		if w.glyph == "" {
			if svg != nil {
				t.Errorf("row %d (%s) unexpectedly rendered an <svg> glyph", i, w.workload)
			}
			continue
		}
		if svg == nil {
			t.Fatalf("row %d (%s) missing severity <svg> glyph", i, w.workload)
		}
		if !htmlHasClass(svg, "gl") {
			t.Errorf("row %d (%s) glyph missing gl class", i, w.workload)
		}
		if hidden, _ := htmlAttr(svg, "aria-hidden"); hidden != "true" {
			t.Errorf("row %d (%s) glyph aria-hidden = %q, want true", i, w.workload, hidden)
		}
		if hrCell.FirstChild != svg {
			t.Errorf("row %d (%s) glyph must precede the percentage text", i, w.workload)
		}
		var useHref string
		for c := svg.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "use" {
				useHref, _ = htmlAttr(c, "href")
				break
			}
		}
		if useHref != w.glyph {
			t.Errorf("row %d (%s) glyph href = %q, want %q", i, w.workload, useHref, w.glyph)
		}
	}
}

func TestRender_OverdueBadge(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t-a", EnabledCount: 1,
			Collectors: []CollectorStatus{{
				Name: "wedged", Enabled: true, HasRun: true, LastSuccess: true,
				IntervalSec: 300, Overdue: true, Runs: 2,
			}},
		}},
		GeneratedAt: "2026-07-16T12:00:00Z",
	}
	if !strings.Contains(renderString(t, s), "overdue") {
		t.Errorf("body missing overdue badge")
	}
}

func TestSparkline_Empty(t *testing.T) {
	if got := sparkline(nil); got != "" {
		t.Errorf("sparkline(nil) = %q, want empty", got)
	}
	if got := sparkline([]int64{5}); got != "" {
		t.Errorf("sparkline(single) = %q, want empty (needs >=2 points)", got)
	}
	if got := sparkline([]int64{1, 2, 3}); !strings.Contains(string(got), "<polyline") {
		t.Errorf("sparkline(3) = %q, want a polyline", got)
	}
}

func TestOutcomeStrip(t *testing.T) {
	if got := outcomeStrip(nil); got != "" {
		t.Errorf("outcomeStrip(nil) = %q, want empty", got)
	}
	got := string(outcomeStrip([]bool{true, false}))
	if !strings.Contains(got, `<i></i>`) || !strings.Contains(got, `<i class="f"></i>`) {
		t.Errorf("outcomeStrip = %q, want ok and fail ticks", got)
	}
}

// TestRender_NoTimeDependence guards that render never panics on a fully
// zero-valued CollectorStatus (defensive: an unrun, no-history row).
func TestRender_NoTimeDependence(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthStarting,
		Tenants: []TenantStatus{{TenantID: "t", EnabledCount: 1, PendingCount: 1,
			Collectors: []CollectorStatus{{Name: "c", Enabled: true}}}},
	}
	_ = renderString(t, s)
}

// TestRender_TrendChartsAndCards locks the Overview tab's trend sections
// (#227): every chart id the JS registers must exist in the markup, or
// registerChart silently binds to nothing and the chart never draws.
func TestRender_TrendChartsAndCards(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"}, Health: healthHealthy,
		Runtime: RuntimeInfo{
			Goroutines: 42, GOMAXPROCS: 8, HeapAlloc: "12M", HeapAllocBytes: 12 << 20, NumGC: 7,
			GoroutinesSeries: []int{40, 42}, HeapAllocSeries: []uint64{1, 2}, GCRateSeries: []float64{0.5},
		},
		Throughput: ThroughputInfo{
			MetricPointsPerSec: 12.5, LogRecordsPerSec: 3,
			MetricPointsSeries: []float64{10, 12.5}, LogRecordsSeries: []float64{2, 3},
		},
		Fleet:       FleetInfo{Enabled: 58, Failing: 1, Pending: 0, MeanDurationMs: 431.5},
		SeriesTrend: CardinalityTrend{TotalSeries: 1200, Series: []int{1100, 1200}},
	}
	body := renderString(t, s)

	for _, want := range []string{
		"Runtime trend", "Throughput &amp; fleet trend",
		`id="chGoroutines"`, `id="chHeap"`, `id="chGC"`,
		`id="chEmit"`, `id="chCard"`, `id="chFailing"`, `id="chDuration"`,
		`id="goroutines"`, `id="heapAlloc"`, `id="numGC"`, `id="gcRate"`,
		`id="metricRate"`, `id="logRate"`, `id="activeSeries"`, `id="fleetFailing"`, `id="meanDuration"`,
		"function registerChart", "function drawChart", "function redrawCharts",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}

	// Every chart the JS registers must have a matching element in the markup.
	for _, id := range []string{"chGoroutines", "chHeap", "chGC", "chEmit", "chCard", "chFailing", "chDuration"} {
		if !strings.Contains(body, "registerChart('"+id+"'") {
			t.Errorf("chart %q has markup but is never registered", id)
		}
	}

	// The server-rendered (noscript) values must be present, so the page is
	// meaningful before the first poll completes.
	for _, want := range []string{">42<", ">12M<", ">58<"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing server-rendered value %q", want)
		}
	}
}

func TestRender_DeliveryDistinguishesSDKHandoffFromExporterAcceptance(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Delivery: &DeliveryStatus{
			Metrics: DeliverySignalStatus{
				State:              telemetry.DeliveryStateDegraded,
				ExportAttempts:     4,
				ExportSuccesses:    2,
				ExportFailures:     2,
				ForceFlushFailures: 1,
				ShutdownFailures:   1,
				LastSuccessAt:      "2026-07-26T10:00:00.123456789Z",
				LastFailureAt:      "2026-07-26T10:01:00.123456789Z",
				LastFailureCode:    telemetry.DeliveryFailureShutdownFailed,
			},
			Logs: DeliverySignalStatus{
				State:           telemetry.DeliveryStateHealthy,
				ExportAttempts:  7,
				ExportSuccesses: 7,
				LastSuccessAt:   "2026-07-26T10:02:00.123456789Z",
			},
		},
	})

	for _, want := range []string{
		"Emitted to SDK",
		"Exporter accepted",
		"Metrics",
		"Logs",
		string(telemetry.DeliveryStateDegraded),
		string(telemetry.DeliveryStateHealthy),
		"shutdown failed",
		"2026-07-26T10:00:00.123456789Z",
		"2026-07-26T10:01:00.123456789Z",
		"d.delivery",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("delivery status page missing %q", want)
		}
	}
}

func TestRender_DeliveryBlockIsAbsentWithoutSource(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
	})
	if strings.Contains(body, "Exporter accepted") {
		t.Errorf("delivery block rendered without a DeliverySource")
	}
}

func TestRender_CapacityDistinguishesExactCountersFromEstimatedCost(t *testing.T) {
	ratio := 0.5
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Capacity: &CapacityStatus{
			Volume: []CapacityVolumeRow{{
				TenantID:        "tenant-a",
				Collector:       "entra.signins",
				IngestTransport: telemetry.TransportGraph,
				TrafficClass:    telemetry.TrafficClassSteadyState,
				SourceRecords:   11,
				MetricPoints:    3,
				LogPoints:       7,
			}},
			Transport: CapacityTransportStatus{
				Metrics: CapacityTransportSignalStatus{
					TransmittedPayloadBytes: 1234,
					RetryAttempts:           2,
				},
				Logs: CapacityTransportSignalStatus{
					TransmittedPayloadBytes: 5678,
					RetryAttempts:           3,
				},
			},
			Cost: &CostStatus{
				Currency:                  "GBP",
				Version:                   "ops-2026-07",
				Source:                    "internal-finops",
				EffectiveAt:               "2026-07-26T00:00:00Z",
				Period:                    "168h0m0s",
				ObservedIntervalSeconds:   10,
				ProjectedPeriodMicrounits: 500000,
				BudgetMicrounits:          1000000,
				BudgetRatio:               &ratio,
				BudgetPercent:             50,
				IntervalScope:             "all_observed_traffic",
				ProjectionScope:           "recurring_steady_state_only",
				Rows: []CostRowStatus{{
					TenantID:                  "tenant-a",
					Collector:                 "entra.signins",
					IngestTransport:           "graph",
					TrafficClass:              "steady_state",
					Attribution:               "estimated",
					AllocatedPayloadBytes:     6812,
					IntervalMicrounits:        900000,
					ProjectedPeriodMicrounits: 500000,
				}, {
					TenantID:                  "tenant-a",
					Collector:                 "cold-backfill",
					IngestTransport:           "blob",
					TrafficClass:              "cold_start_backfill",
					Attribution:               "estimated",
					AllocatedPayloadBytes:     100,
					IntervalMicrounits:        100000,
					ProjectedPeriodMicrounits: 0,
				}},
			},
		},
	})

	for _, want := range []string{
		"Capacity",
		"Exact cumulative counters",
		"entra.signins",
		"1K (1,234 B)",
		"5K (5,678 B)",
		"Estimate, not invoice",
		"all observed traffic",
		"recurring steady state only",
		"Observed interval cost",
		"Recurring projected",
		"estimated",
		"cold-backfill",
		"cold start backfill",
		"6K (6,812 B)",
		"100 B",
		"GBP 0.900000",
		"GBP 0.500000",
		"GBP 0.100000",
		"GBP 0.000000",
		"GBP 0.500000 / GBP 1.000000",
		"ops-2026-07",
		"internal-finops",
		"50%",
		`id="costBudgetDetail"`,
		"setText('costBudgetDetail'",
		"d.capacity",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("capacity status page missing %q", want)
		}
	}
	markupOnly, _, _ := strings.Cut(body, "<script>")
	if strings.Contains(markupOnly, "microunits") {
		t.Errorf("capacity cost HTML still exposes raw word %q", "microunits")
	}
}

func TestRender_CostBlockIsAbsentWhenPricingDisabled(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Capacity: &CapacityStatus{
			Volume: []CapacityVolumeRow{{
				TenantID:      "tenant-a",
				Collector:     "entra.signins",
				SourceRecords: 11,
			}},
		},
	})
	if !strings.Contains(body, "Exact cumulative counters") {
		t.Errorf("exact capacity counters are absent when pricing is disabled")
	}
	if strings.Contains(body, "Estimate, not invoice") {
		t.Errorf("pricing block rendered while cost is disabled")
	}
}

// TestRender_ThrottleHeadroomSparkline asserts each throttle row carries its
// headroom trend, so a bucket that is draining is visible as a slope and not
// only as a single instantaneous percentage.
func TestRender_ThrottleHeadroomSparkline(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"}, Health: healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t-a",
			RateLimits: []RateLimitStatus{{
				Workload: "reporting", LimitPerSec: 0.5, Burst: 5, Tokens: 2.5, HeadroomPct: 50,
				HeadroomSeries: []float64{100, 80, 50},
			}},
		}},
	}
	body := renderString(t, s)
	if !strings.Contains(body, ">trend<") {
		t.Errorf("throttle table missing the trend column header")
	}
	if !strings.Contains(body, `class="spark"`) {
		t.Errorf("throttle row missing its headroom sparkline")
	}
}

func TestRender_ChartsAndSparklinesTextAlternatives(t *testing.T) {
	s := Status{
		Service: ServiceInfo{Version: "0.1.0"}, Health: healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "t-a",
			RateLimits: []RateLimitStatus{
				{
					Workload: "reporting", LimitPerSec: 0.5, Burst: 5, Tokens: 2.5, HeadroomPct: 50,
					HeadroomSeries: []float64{100, 80, 50},
				},
				{
					Workload: "ipc", LimitPerSec: 1, Burst: 5, Tokens: 5, HeadroomPct: 100,
					HeadroomSeries: []float64{100},
				},
			},
			Collectors: []CollectorStatus{
				{
					Name: "devices", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300,
					LastDurationMs: 42, DurationMsSeries: []int64{40, 44, 42}, OutcomeSeries: []bool{true, true, true},
				},
				{
					Name: "users", Enabled: true, HasRun: true, LastSuccess: true, IntervalSec: 300,
					LastDurationMs: 12, DurationMsSeries: []int64{12}, OutcomeSeries: []bool{true},
				},
			},
		}},
	}
	body := renderString(t, s)
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	chartLabels := map[string]string{}
	var sparks []*html.Node
	var throttleBodies []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "svg" && htmlHasClass(n, "chart") {
				id, _ := htmlAttr(n, "id")
				role, _ := htmlAttr(n, "role")
				if role != "img" {
					t.Errorf("chart %q role = %q, want img", id, role)
				}
				label, _ := htmlAttr(n, "aria-label")
				chartLabels[id] = label
			}
			if n.Data == "svg" && htmlHasClass(n, "spark") {
				sparks = append(sparks, n)
			}
			if n.Data == "table" && htmlHasClass(n, "rl") {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.ElementNode && c.Data == "tbody" {
						throttleBodies = append(throttleBodies, c)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	wantCharts := []string{"chGoroutines", "chHeap", "chGC", "chEmit", "chCard", "chFailing", "chDuration"}
	if len(chartLabels) != len(wantCharts) {
		t.Fatalf("chart svg count = %d, want %d", len(chartLabels), len(wantCharts))
	}
	for _, id := range wantCharts {
		if strings.TrimSpace(chartLabels[id]) == "" {
			t.Errorf("chart %q missing non-empty aria-label in served HTML", id)
		}
	}

	if len(sparks) != 2 {
		t.Fatalf("sparkline svg count = %d, want 2 (1 headroom, 1 duration)", len(sparks))
	}
	wantSparkLabels := []string{
		"first 100%, latest 50%, minimum 50%, maximum 100%",
		"first 40ms, latest 42ms, minimum 40ms, maximum 44ms",
	}
	for i, sp := range sparks {
		if role, _ := htmlAttr(sp, "role"); role != "img" {
			t.Errorf("spark[%d] role = %q, want img", i, role)
		}
		if hidden, ok := htmlAttr(sp, "aria-hidden"); ok {
			t.Errorf("spark[%d] still has aria-hidden=%q", i, hidden)
		}
		if got, _ := htmlAttr(sp, "aria-label"); got != wantSparkLabels[i] {
			t.Errorf("spark[%d] aria-label = %q, want %q", i, got, wantSparkLabels[i])
		}
	}

	if len(throttleBodies) != 1 {
		t.Fatalf("throttle tbody count = %d, want 1", len(throttleBodies))
	}
	var rows []*html.Node
	for c := throttleBodies[0].FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == "tr" {
			rows = append(rows, c)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("throttle rows = %d, want 2", len(rows))
	}
	var cells []*html.Node
	for c := rows[1].FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == "td" {
			cells = append(cells, c)
		}
	}
	trendCell := cells[len(cells)-1]
	var srSpan *html.Node
	for c := trendCell.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == "span" && htmlHasClass(c, "sr-only") {
			srSpan = c
		}
	}
	if srSpan == nil {
		t.Fatal("throttle trend cell with <2 samples missing <span class=\"sr-only\">")
	}
	if got := htmlText(srSpan); got != "no trend yet" {
		t.Errorf("short throttle trend sr-only text = %q, want %q", got, "no trend yet")
	}
}

func TestSparkline_TextAlternatives(t *testing.T) {
	durRising := string(sparkline([]int64{10, 20, 35}))
	if !strings.Contains(durRising, `role="img"`) || strings.Contains(durRising, `aria-hidden`) {
		t.Errorf("duration sparkline = %q, want role=\"img\" without aria-hidden", durRising)
	}
	if !strings.Contains(durRising, `aria-label="first 10ms, latest 35ms, minimum 10ms, maximum 35ms"`) {
		t.Errorf("duration rising sparkline = %q", durRising)
	}

	durFlat := string(sparkline([]int64{15, 15, 15}))
	if !strings.Contains(durFlat, `aria-label="first 15ms, latest 15ms, minimum 15ms, maximum 15ms"`) {
		t.Errorf("duration flat sparkline = %q", durFlat)
	}

	headFalling := string(sparklineF([]float64{100, 75, 50}))
	if !strings.Contains(headFalling, `role="img"`) || strings.Contains(headFalling, `aria-hidden`) {
		t.Errorf("headroom sparkline = %q, want role=\"img\" without aria-hidden", headFalling)
	}
	if !strings.Contains(headFalling, `aria-label="first 100%, latest 50%, minimum 50%, maximum 100%"`) {
		t.Errorf("headroom falling sparkline = %q", headFalling)
	}

	for _, short := range [][]float64{nil, {80}} {
		if got := string(sparklineF(short)); got != `<span class="sr-only">no trend yet</span>` {
			t.Errorf("sparklineF(%v) = %q, want visually hidden no trend yet", short, got)
		}
	}

	long := make([]int64, 45)
	for i := range long {
		long[i] = int64(i + 1)
	}
	durLong := string(sparkline(long))
	if !strings.Contains(durLong, `aria-label="first 6ms, latest 45ms, minimum 6ms, maximum 45ms"`) {
		t.Errorf("sparkline(>40 samples) = %q, want last 40 samples summarized", durLong)
	}
}

func TestRender_ThrottleHeadroomEmptyState(t *testing.T) {
	const emptyLine = "No throttle buckets in use yet."

	for _, tc := range []struct {
		name      string
		tenants   []TenantStatus
		wantEmpty bool
	}{
		{
			name:      "no tenants",
			tenants:   nil,
			wantEmpty: true,
		},
		{
			name: "tenants without rate limits",
			tenants: []TenantStatus{
				{TenantID: "t-a", EnabledCount: 1},
				{TenantID: "t-b", EnabledCount: 1, RateLimits: []RateLimitStatus{}},
			},
			wantEmpty: true,
		},
		{
			name: "at least one tenant has rate limits",
			tenants: []TenantStatus{
				{TenantID: "t-idle", EnabledCount: 1},
				{
					TenantID:     "t-active",
					EnabledCount: 1,
					RateLimits: []RateLimitStatus{
						{Workload: "reporting", LimitPerSec: 0.5, Burst: 5, Tokens: 4, HeadroomPct: 80},
					},
				},
			},
			wantEmpty: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := renderString(t, Status{
				Service:     ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
				Health:      healthHealthy,
				Tenants:     tc.tenants,
				GeneratedAt: "2026-07-19T12:00:00Z",
			})
			if n := strings.Count(body, "Throttle headroom"); n != 1 {
				t.Errorf("Throttle headroom count = %d, want 1", n)
			}

			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatalf("parse HTML: %v", err)
			}
			var throttle *html.Node
			var findThrottle func(*html.Node)
			findThrottle = func(n *html.Node) {
				if n.Type == html.ElementNode {
					if id, ok := htmlAttr(n, "id"); ok && id == "throttle" {
						throttle = n
						return
					}
				}
				for c := n.FirstChild; c != nil && throttle == nil; c = c.NextSibling {
					findThrottle(c)
				}
			}
			findThrottle(doc)
			if throttle == nil {
				t.Fatal("missing #throttle element")
			}

			var mutedPs []*html.Node
			var tables []*html.Node
			var collect func(*html.Node)
			collect = func(n *html.Node) {
				if n.Type == html.ElementNode {
					if n.Data == "p" && htmlHasClass(n, "muted") {
						mutedPs = append(mutedPs, n)
					}
					if n.Data == "table" && htmlHasClass(n, "rl") {
						tables = append(tables, n)
					}
				}
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					collect(c)
				}
			}
			collect(throttle)

			if tc.wantEmpty {
				if len(tables) != 0 {
					t.Errorf("throttle table count = %d, want 0", len(tables))
				}
				if len(mutedPs) != 1 {
					t.Fatalf("#throttle p.muted count = %d, want 1", len(mutedPs))
				}
				if got := htmlText(mutedPs[0]); got != emptyLine {
					t.Errorf("#throttle p.muted text = %q, want %q", got, emptyLine)
				}
			} else {
				if len(tables) != 1 {
					t.Errorf("throttle table count = %d, want 1", len(tables))
				}
				if len(mutedPs) != 0 {
					t.Errorf("#throttle p.muted count = %d, want 0", len(mutedPs))
				}
				if strings.Contains(htmlText(throttle), emptyLine) {
					t.Errorf("#throttle unexpectedly contains %q when rate limits exist", emptyLine)
				}
			}
		})
	}
}

func TestRender_MissingCapabilitiesAcrossRowShapes(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "tenant-a",
			Collectors: []CollectorStatus{
				{
					Name:      "enabled-blocked",
					Enabled:   true,
					Transport: string(telemetry.TransportGraph),
					Availability: &CollectorAvailability{
						State:               availability.StateBlocked,
						Reason:              availability.ReasonPermissionDenied,
						Transport:           telemetry.TransportGraph,
						Limitations:         []availability.Limitation{"partial_scope"},
						MissingCapabilities: []availability.MissingCapability{"cap_enabled_a", "cap_enabled_b"},
					},
				},
				{
					Name:      "enabled-missing-only",
					Enabled:   true,
					Transport: string(telemetry.TransportGraph),
					Availability: &CollectorAvailability{
						State:               availability.StateBlocked,
						Transport:           telemetry.TransportGraph,
						MissingCapabilities: []availability.MissingCapability{"cap_only"},
					},
				},
				{
					Name:      "covered-missing",
					Enabled:   false,
					Transport: string(telemetry.TransportGraph),
					CoveredBy: &Coverage{
						Collector: "blob-twin",
						Transport: string(telemetry.TransportBlob),
					},
					Availability: &CollectorAvailability{
						State:               availability.StateCovered,
						Reason:              availability.ReasonCoveredByAlternative,
						Transport:           telemetry.TransportGraph,
						MissingCapabilities: []availability.MissingCapability{"cap_covered_a", "cap_covered_b"},
					},
				},
				{
					Name:      "skipped-missing",
					Enabled:   false,
					Transport: string(telemetry.TransportGraph),
					Availability: &CollectorAvailability{
						State:               availability.StateBlocked,
						Reason:              availability.ReasonLicenseUnavailable,
						Transport:           telemetry.TransportGraph,
						MissingCapabilities: []availability.MissingCapability{"cap_skipped_a", "cap_skipped_b"},
					},
				},
			},
		}},
	})

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	rowsByName := map[string]*html.Node{}
	var findRows func(*html.Node, bool)
	findRows = func(n *html.Node, inTenants bool) {
		if n.Type == html.ElementNode {
			if id, ok := htmlAttr(n, "id"); ok && id == "tenants" {
				inTenants = true
			}
			if inTenants && n.Data == "tr" {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.ElementNode && c.Data == "td" {
						for gc := c.FirstChild; gc != nil; gc = gc.NextSibling {
							if gc.Type == html.ElementNode && gc.Data == "code" {
								rowsByName[htmlText(gc)] = n
							}
						}
						break
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findRows(c, inTenants)
		}
	}
	findRows(doc, false)

	cellTextAt := func(tr *html.Node, idx int) string {
		i := 0
		for c := tr.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "td" {
				if i == idx {
					return htmlText(c)
				}
				i++
			}
		}
		return ""
	}

	enabledRow := rowsByName["enabled-blocked"]
	if enabledRow == nil {
		t.Fatal("missing enabled-blocked row")
	}
	if got := cellTextAt(enabledRow, 1); !strings.Contains(got, "permission denied \u00b7 partial scope \u00b7 missing: cap_enabled_a, cap_enabled_b \u00b7 via graph") {
		t.Errorf("enabled-blocked state cell = %q, want missing capabilities detail", got)
	}

	missingOnlyRow := rowsByName["enabled-missing-only"]
	if missingOnlyRow == nil {
		t.Fatal("missing enabled-missing-only row")
	}
	var subText string
	var findSub func(*html.Node)
	findSub = func(n *html.Node) {
		if n.Type == html.ElementNode && htmlHasClass(n, "sub") {
			subText = htmlText(n)
			return
		}
		for c := n.FirstChild; c != nil && subText == ""; c = c.NextSibling {
			findSub(c)
		}
	}
	findSub(missingOnlyRow)
	if subText != "missing: cap_only \u00b7 via graph" {
		t.Errorf("enabled-missing-only .sub = %q, want %q", subText, "missing: cap_only \u00b7 via graph")
	}

	coveredRow := rowsByName["covered-missing"]
	if coveredRow == nil {
		t.Fatal("missing covered-missing row")
	}
	if got := cellTextAt(coveredRow, 2); !strings.Contains(got, "covered by alternative \u00b7 missing: cap_covered_a, cap_covered_b") {
		t.Errorf("covered-missing detail cell = %q, want missing capabilities detail", got)
	}

	skippedRow := rowsByName["skipped-missing"]
	if skippedRow == nil {
		t.Fatal("missing skipped-missing row")
	}
	if got := cellTextAt(skippedRow, 2); got != "license unavailable \u00b7 missing: cap_skipped_a, cap_skipped_b \u00b7 via graph" {
		t.Errorf("skipped-missing detail cell = %q, want %q", got, "license unavailable \u00b7 missing: cap_skipped_a, cap_skipped_b \u00b7 via graph")
	}
}

func TestRender_EmptyTenantPlaceholderAttribute(t *testing.T) {
	body := renderString(t, Status{
		Service: ServiceInfo{Version: "0.1.0"},
		Health:  healthHealthy,
		Tenants: []TenantStatus{{
			TenantID: "tenant-empty",
		}},
	})

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	var placeholder *html.Node
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, inTenantsTbody bool) {
		if n.Type == html.ElementNode {
			if id, ok := htmlAttr(n, "id"); ok && id == "tenants" {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c, true)
				}
				return
			}
			if inTenantsTbody && n.Data == "tr" {
				if v, ok := htmlAttr(n, "data-placeholder"); ok && v == "true" {
					placeholder = n
					return
				}
			}
		}
		for c := n.FirstChild; c != nil && placeholder == nil; c = c.NextSibling {
			walk(c, inTenantsTbody)
		}
	}
	walk(doc, false)

	if placeholder == nil {
		t.Fatal("missing empty-tenant placeholder <tr data-placeholder=\"true\">")
	}
	if got := htmlText(placeholder); !strings.Contains(got, "No collectors registered or skipped for this tenant.") {
		t.Errorf("placeholder text = %q, want empty-tenant notice", got)
	}
}

func TestFormatters_UnitEdgeCases(t *testing.T) {
	t.Run("formatCost", func(t *testing.T) {
		cases := []struct {
			name     string
			value    any
			currency string
			want     string
		}{
			{name: "standard positive", value: uint64(1234567), currency: "USD", want: "USD 1.234567"},
			{name: "zero", value: uint64(0), currency: "USD", want: "USD 0.000000"},
			{name: "negative sub-unit", value: int64(-500000), currency: "USD", want: "USD -0.500000"},
			{name: "negative multi-unit", value: int64(-1234567), currency: "GBP", want: "GBP -1.234567"},
			{name: "negative zero float", value: math.Copysign(0, -1), currency: "USD", want: "USD 0.000000"},
			{name: "large grouped", value: uint64(1234567890123), currency: "USD", want: "USD 1,234,567.890123"},
			{name: "empty currency", value: uint64(1234567), currency: "", want: "1.234567"},
			{name: "whitespace currency", value: int64(-42), currency: "  ", want: "-0.000042"},
			{name: "nan float", value: math.NaN(), currency: "USD", want: "USD 0.000000"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := formatCost(tc.value, tc.currency); got != tc.want {
					t.Errorf("formatCost(%v, %q) = %q, want %q", tc.value, tc.currency, got, tc.want)
				}
			})
		}
	})

	t.Run("formatBytes", func(t *testing.T) {
		cases := []struct {
			value any
			want  string
		}{
			{uint64(0), "0 B"},
			{uint64(512), "512 B"},
			{uint64(1023), "1023 B"},
			{uint64(1024), "1K (1,024 B)"},
			{uint64(1572864), "1M (1,572,864 B)"},
			{uint64(1073741824), "1G (1,073,741,824 B)"},
			{uint64(1125899906842624), "1P (1,125,899,906,842,624 B)"},
			{-10, "0 B"},
		}
		for _, tc := range cases {
			if got := formatBytes(tc.value); got != tc.want {
				t.Errorf("formatBytes(%v) = %q, want %q", tc.value, got, tc.want)
			}
		}
	})

	t.Run("formatCount", func(t *testing.T) {
		cases := []struct {
			value any
			want  string
		}{
			{uint64(0), "0"},
			{uint64(999), "999"},
			{uint64(1000), "1,000"},
			{uint64(1572864), "1,572,864"},
			{int64(-12345), "-12,345"},
			{int64(math.MinInt64), "-9,223,372,036,854,775,808"},
			{uint64(math.MaxUint64), "18,446,744,073,709,551,615"},
		}
		for _, tc := range cases {
			if got := formatCount(tc.value); got != tc.want {
				t.Errorf("formatCount(%v) = %q, want %q", tc.value, got, tc.want)
			}
		}
	})

	t.Run("formatToken", func(t *testing.T) {
		cases := []struct {
			value any
			want  string
		}{
			{"", ""},
			{nil, ""},
			{readinessWaitingForFirstSuccess, "waiting for first success"},
			{readinessNoWorkingTenants, "no working tenants"},
			{availability.StateHealthyEmpty, "healthy empty"},
			{availability.StateStartupFailed, "startup failed"},
			{telemetry.TrafficClassSteadyState, "steady state"},
			{telemetry.TrafficClassColdStartBackfill, "cold start backfill"},
			{telemetry.DeliveryFailureShutdownFailed, "shutdown failed"},
		}
		for _, tc := range cases {
			if got := formatToken(tc.value); got != tc.want {
				t.Errorf("formatToken(%v) = %q, want %q", tc.value, got, tc.want)
			}
		}
	})

	t.Run("formatInterval", func(t *testing.T) {
		cases := []struct {
			sec  any
			want string
		}{
			{int64(0), "0s"},
			{int64(-30), "-30s"},
			{int64(-300), "-5m"},
			{int64(30), "30s"},
			{int64(60), "1m"},
			{int64(90), "1m30s"},
			{int64(300), "5m"},
			{int64(3600), "1h"},
			{int64(5400), "1h30m"},
			{int64(3605), "1h5s"},
			{int64(90000), "25h"},
		}
		for _, tc := range cases {
			if got := formatInterval(tc.sec); got != tc.want {
				t.Errorf("formatInterval(%v) = %q, want %q", tc.sec, got, tc.want)
			}
		}
	})

	t.Run("formatDurationMs", func(t *testing.T) {
		cases := []struct {
			ms   any
			want string
		}{
			{int64(-5), "0ms"},
			{int64(0), "0ms"},
			{int64(250), "250ms"},
			{int64(999), "999ms"},
			{int64(1000), "1.0s"},
			{int64(1500), "1.5s"},
			{int64(14523), "14.5s"},
			{int64(14550), "14.6s"},
		}
		for _, tc := range cases {
			if got := formatDurationMs(tc.ms); got != tc.want {
				t.Errorf("formatDurationMs(%v) = %q, want %q", tc.ms, got, tc.want)
			}
		}
	})
}

func TestRender_FormattedUnitsStatesAndLabels(t *testing.T) {
	ratio := 0.5
	var b strings.Builder
	m := pageModel{
		Status: Status{
			Service: ServiceInfo{Version: "0.1.0", GoVersion: "go1.24"},
			Health:  healthHealthy,
			Readiness: ReadinessStatus{
				Ready:  false,
				State:  readinessWaitingForFirstSuccess,
				Reason: "waiting for the first successful collector run",
			},
			Tenants: []TenantStatus{{
				TenantID: "tenant-a",
				Collectors: []CollectorStatus{
					{
						Name:           "entra.signins",
						Enabled:        true,
						HasRun:         true,
						LastSuccess:    true,
						IntervalSec:    300,
						Runs:           1234,
						LastDurationMs: 250,
						Availability: &CollectorAvailability{
							State:       availability.StateHealthyEmpty,
							Reason:      availability.ReasonEmpty,
							Limitations: []availability.Limitation{availability.LimitationRiskyUsers},
						},
					},
					{
						Name:           "entra.devices",
						Enabled:        true,
						HasRun:         true,
						LastSuccess:    true,
						IntervalSec:    5400,
						Runs:           42,
						LastDurationMs: 14523,
						Availability: &CollectorAvailability{
							State:  availability.StateHealthy,
							Reason: availability.ReasonSuccess,
						},
					},
				},
			}},
			Capacity: &CapacityStatus{
				Volume: []CapacityVolumeRow{{
					TenantID:        "tenant-a",
					Collector:       "entra.signins",
					IngestTransport: telemetry.TransportGraph,
					TrafficClass:    telemetry.TrafficClassSteadyState,
					SourceRecords:   12345,
					MetricPoints:    23456,
					LogPoints:       34567,
				}},
				Transport: CapacityTransportStatus{
					Metrics: CapacityTransportSignalStatus{TransmittedPayloadBytes: 1572864, RetryAttempts: 1200},
					Logs:    CapacityTransportSignalStatus{TransmittedPayloadBytes: 2048, RetryAttempts: 0},
				},
				Cost: &CostStatus{
					Currency:                  "USD",
					Version:                   "v1",
					Source:                    "finops",
					EffectiveAt:               "2026-07-26T00:00:00Z",
					Period:                    "24h0m0s",
					IntervalMicrounits:        1234567,
					ProjectedPeriodMicrounits: 2500000,
					BudgetMicrounits:          5000000,
					BudgetRatio:               &ratio,
					BudgetPercent:             50,
					Rows: []CostRowStatus{{
						TenantID:                  "tenant-a",
						Collector:                 "entra.signins",
						IngestTransport:           "graph",
						TrafficClass:              "steady_state",
						Attribution:               "estimated",
						AllocatedPayloadBytes:     1572864,
						IntervalMicrounits:        1234567,
						ProjectedPeriodMicrounits: 2500000,
					}},
				},
			},
		},
		Config: ConfigView{
			Cardinality: ConfigCardinalityView{PerMetricLimit: 2000},
		},
		Cardinality: CardinalityView{
			TotalActiveSeries: 3500,
			MetricCount:       12,
			PerMetricLimit:    2000,
			Metrics: []CardinalityMetric{
				{Metric: "graph2otel.users.total", Count: 1500, HeadroomPct: 25},
			},
		},
	}
	if err := render(&b, m); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := b.String()

	for _, want := range []string{
		"USD 2.500000",
		"USD 1.234567",
		"USD 2.500000 / USD 5.000000",
		"1M (1,572,864 B)",
		"2K (2,048 B)",
		"1,200",
		"12,345",
		"23,456",
		"34,567",
		"waiting for first success",
		`data-state="healthy_empty"`,
		">healthy empty<",
		"risky users",
		"<b>healthy empty</b>",
		"<b>startup failed</b>",
		"steady state",
		"Per-metric series limit (per_metric_limit)",
		"series limit per metric",
		"3,500",
		"2,000",
		"1,500",
		">5m<",
		">1h30m<",
		">250ms<",
		">14.5s<",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}
	markupOnly, _, _ := strings.Cut(body, "<script>")
	for _, unwanted := range []string{
		"microunits",
		">waiting_for_first_success<",
		">healthy_empty<",
		">startup_failed<",
		">steady_state<",
		"Cardinality per_metric_limit",
		">per_metric_limit<",
	} {
		if strings.Contains(markupOnly, unwanted) {
			t.Errorf("rendered HTML unexpectedly contains raw token %q", unwanted)
		}
	}

	_ = config.Config{}
}

func TestRender_CollectorFilterLabel(t *testing.T) {
	s := New(config.AdminConfig{Enabled: true, Addr: "127.0.0.1:0"}, nil, nil, nil, nil, nil, nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", w.Code)
	}

	doc, err := html.Parse(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	var filterbar *html.Node
	var findFilterbar func(*html.Node)
	findFilterbar = func(n *html.Node) {
		if filterbar != nil {
			return
		}
		if n.Type == html.ElementNode && htmlHasClass(n, "filterbar") {
			filterbar = n
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findFilterbar(c)
		}
	}
	findFilterbar(doc)
	if filterbar == nil {
		t.Fatal("served page missing .filterbar")
	}

	var (
		filterwrap  *html.Node
		input       *html.Node
		label       *html.Node
		icon        *html.Node
		labelInWrap bool
		inputInWrap bool
		iconInWrap  bool
	)
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, inWrap bool) {
		nextInWrap := inWrap
		if n.Type == html.ElementNode {
			if htmlHasClass(n, "filterwrap") {
				filterwrap = n
				nextInWrap = true
			}
			if n.Data == "label" {
				if forAttr, ok := htmlAttr(n, "for"); ok && forAttr == "collectorFilter" {
					label = n
					labelInWrap = inWrap
				}
			}
			if id, ok := htmlAttr(n, "id"); ok && id == "collectorFilter" {
				input = n
				inputInWrap = inWrap
			}
			if n.Data == "svg" && inWrap {
				icon = n
				iconInWrap = true
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, nextInWrap)
		}
	}
	walk(filterbar, false)

	if label == nil {
		t.Fatal(`missing <label for="collectorFilter"> inside .filterbar`)
	}
	if labelInWrap {
		t.Error(`<label for="collectorFilter"> must sit outside .filterwrap so the icon stays centered`)
	}
	if got := htmlText(label); got != "Filter collectors" {
		t.Errorf("filter label text = %q, want %q", got, "Filter collectors")
	}

	if filterwrap == nil {
		t.Fatal("missing .filterwrap inside .filterbar")
	}
	if input == nil || input.Data != "input" {
		t.Fatal("missing <input id=\"collectorFilter\"> inside .filterbar")
	}
	if !inputInWrap {
		t.Error("#collectorFilter must remain inside .filterwrap")
	}
	if icon == nil || !iconInWrap {
		t.Error("missing magnifying-glass <svg> icon inside .filterwrap")
	} else if hidden, _ := htmlAttr(icon, "aria-hidden"); hidden != "true" {
		t.Errorf("filter icon aria-hidden = %q, want %q", hidden, "true")
	}
	if _, hasAriaLabel := htmlAttr(input, "aria-label"); hasAriaLabel {
		t.Error("#collectorFilter must not carry aria-label once bound to <label for=\"collectorFilter\">")
	}
	if oninput, _ := htmlAttr(input, "oninput"); oninput != "filterAll(this)" {
		t.Errorf("#collectorFilter oninput = %q, want %q", oninput, "filterAll(this)")
	}
}
