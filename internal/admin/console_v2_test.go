package admin

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"golang.org/x/net/html"
)

// The console shares Orbit's family palette. Pin its bytes, theme selection,
// self-hosted fonts, same-origin requests and WCAG contrast together.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

// familyTokenBlock is the portable Orbit block used at the start of <style>.
func familyTokenBlock(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "design/console-v3/tokens.css")
}

// tokenBlockEqual reports whether the page's <style> opens with token verbatim.
func tokenBlockEqual(page, token string) bool {
	const open = "<style>\n"
	start := strings.Index(page, open)
	if start < 0 {
		return false
	}
	start += len(open)
	return len(page) >= start+len(token) && page[start:start+len(token)] == token
}

func TestConsoleV3_FamilyTokenBlockMatchesTheSpec(t *testing.T) {
	token := familyTokenBlock(t)
	if !strings.Contains(token, "--t2o-accent:#00645c") || !strings.Contains(token, "Compatibility aliases") {
		t.Fatalf("incorrect Orbit family token block: %.80q", token)
	}
	if page := readRepoFile(t, "internal/admin/page.html.tmpl"); !tokenBlockEqual(page, token) {
		t.Error("internal/admin/page.html.tmpl family token block differs from design/console-v3/tokens.css")
	}
}

// The negative case for the identity guard: a plausible local palette edit,
// a dropped line and a leading edit must all be rejected.
func TestConsoleV3_TokenBlockGuardRejectsMutation(t *testing.T) {
	token := familyTokenBlock(t)
	for name, mutated := range map[string]string{
		"recoloured accent": strings.Replace(token, "--t2o-accent:#00645c", "--t2o-accent:#000000", 1),
		"dropped alias":     strings.Replace(token, "  --pending:var(--t2o-fg-muted);\n", "", 1),
		"truncated block":   token[:len(token)-3],
	} {
		if mutated == token {
			t.Fatalf("%s: mutation did not change the block", name)
		}
		if tokenBlockEqual("<style>\n"+mutated+"\n", token) {
			t.Errorf("%s: guard accepted a mutated token block", name)
		}
	}
	if tokenBlockEqual("<style>\n/* a local comment */\n"+token, token) {
		t.Error("guard accepted content before the token block")
	}
}

func TestConsoleV3_ThemeContractLightDefaultOSPreferenceExplicitWins(t *testing.T) {
	page := readRepoFile(t, "internal/admin/page.html.tmpl")
	for _, want := range []string{
		// Persisted choice is applied before first paint and keeps this repo's key.
		"localStorage.getItem('graph2otel-theme')",
		"localStorage.setItem('graph2otel-theme'",
		// No stored choice: follow the OS, otherwise LIGHT.
		"window.matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light'",
		":root:not([data-theme]){",
		":root[data-theme=\"light\"]{",
		":root[data-theme=\"dark\"]{",
		":root[data-theme=\"light\"]{color-scheme:light}",
		":root[data-theme=\"dark\"]{color-scheme:dark}",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("theme contract missing %q", want)
		}
	}
	if strings.Contains(page, "(prefers-color-scheme: light)") {
		t.Error("page still falls back to dark when the OS expresses no preference")
	}
	// The default :root block is the light palette, so light is the default.
	token := familyTokenBlock(t)
	light, dark := tokenSets(t)
	def := parseTokens(token[:strings.Index(token, "/* No stored preference")])
	for k, v := range light {
		if def[k] != v {
			t.Errorf("default :root %s = %q, want the light value %q", k, def[k], v)
		}
	}
	if light["t2o-bg"] == dark["t2o-bg"] {
		t.Error("light and dark palettes are identical")
	}
}

func TestConsoleV3_FontsAreEmbeddedAndServedOnlyFromTheFixedAllowlist(t *testing.T) {
	s := New(config.AdminConfig{Enabled: true, Addr: "127.0.0.1:0"}, nil, nil, nil, nil, nil, nil)
	for _, name := range []string{
		"space-grotesk-latin.woff2", "space-grotesk-latin-ext.woff2", "space-grotesk-vietnamese.woff2",
		"hanken-grotesk-latin.woff2", "hanken-grotesk-latin-ext.woff2", "JetBrainsMono-Variable.woff2",
	} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, consoleFontPrefix+name, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", name, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != "font/woff2" {
			t.Errorf("%s Content-Type = %q, want font/woff2", name, got)
		}
		if !strings.HasPrefix(w.Body.String(), "wOF2") {
			t.Errorf("%s is not a woff2 file", name)
		}
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, consoleFontPrefix + "unknown.woff2", http.StatusNotFound},
		{http.MethodGet, consoleFontPrefix + "page.html.tmpl", http.StatusNotFound},
		{http.MethodGet, consoleFontPrefix, http.StatusNotFound},
		{http.MethodPost, consoleFontPrefix + "hanken-grotesk-latin.woff2", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	if font, ok := Font("../../page.html.tmpl"); ok || font != nil {
		t.Fatal("Font accepted a non-published filename")
	}
}

var (
	reExternalURL = regexp.MustCompile(`(?i)(?:https?:)?//[a-z0-9][a-z0-9.-]*\.[a-z]{2,}`)
	reURLFunc     = regexp.MustCompile(`url\(\s*["']?([^"')\s]+)`)
	reAttrRef     = regexp.MustCompile(`(?i)\b(?:src|href|action|poster|srcset|data)\s*=\s*"([^"]*)"`)
	reFetchTarget = regexp.MustCompile(`fetch\(\s*'([^']*)'`)
)

// TestConsoleV3_NoExternalNetworkRequests renders the page from a populated
// status and proves nothing in it can reach another origin: no absolute URL
// (the SVG namespace string is the only allowed one and is never fetched), no
// @import, every url()/href/src is local or a data: image, and the only
// network calls in the script are same-origin fetches.
func TestConsoleV3_NoExternalNetworkRequests(t *testing.T) {
	rendered := renderString(t, richStatus())
	for name, body := range map[string]string{
		"rendered page": rendered,
		"page template": readRepoFile(t, "internal/admin/page.html.tmpl"),
	} {
		scrubbed := strings.NewReplacer("http://www.w3.org/2000/svg", "", "http://www.w3.org/1999/xlink", "").Replace(body)
		if m := reExternalURL.FindString(scrubbed); m != "" {
			t.Errorf("%s: external URL %q", name, m)
		}
		if strings.Contains(strings.ToLower(body), "@import") {
			t.Errorf("%s: contains @import", name)
		}
		for _, m := range reURLFunc.FindAllStringSubmatch(body, -1) {
			if !strings.HasPrefix(m[1], "/_static/fonts/") && !strings.HasPrefix(m[1], "data:") {
				t.Errorf("%s: url(%s) is not a local font or data: image", name, m[1])
			}
		}
		for _, m := range reAttrRef.FindAllStringSubmatch(body, -1) {
			ref := m[1]
			if strings.HasPrefix(ref, "{{") || strings.HasPrefix(ref, "#") || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "data:") {
				continue
			}
			t.Errorf("%s: attribute reference %q is not same-origin", name, ref)
		}
		for _, m := range reFetchTarget.FindAllStringSubmatch(body, -1) {
			if !strings.HasPrefix(m[1], "/api/") {
				t.Errorf("%s: fetch(%q) is not a same-origin API call", name, m[1])
			}
		}
		for _, banned := range []string{"XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "<iframe", "<img ", "<script src", "importScripts"} {
			if strings.Contains(body, banned) {
				t.Errorf("%s: uses %s", name, banned)
			}
		}
	}
}

// A planted external reference must be caught by the guard above.
func TestConsoleV3_ExternalURLGuardCatchesPlantedRequests(t *testing.T) {
	for _, planted := range []string{
		`<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">`,
		`@font-face{src:url("//cdn.example.net/a.woff2")}`,
		`<script src="https://cdn.example.net/x.js"></script>`,
	} {
		if reExternalURL.FindString(planted) == "" {
			t.Errorf("guard missed %q", planted)
		}
	}
}

func hexRGB(t *testing.T, hex string) [3]float64 {
	t.Helper()
	if len(hex) != 7 || hex[0] != '#' {
		t.Fatalf("bad color %q", hex)
	}
	var out [3]float64
	for i := range out {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("bad color %q: %v", hex, err)
		}
		out[i] = float64(v) / 255
	}
	return out
}

func luminance(c [3]float64) float64 {
	f := func(v float64) float64 {
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*f(c[0]) + 0.7152*f(c[1]) + 0.0722*f(c[2])
}

func contrast(a, b [3]float64) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

var reToken = regexp.MustCompile(`--(t2o-[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})`)

func parseTokens(block string) map[string]string {
	out := map[string]string{}
	for _, m := range reToken.FindAllStringSubmatch(block, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// tokenSets reads the light and dark palettes from the data-theme blocks of the
// token block, and checks the OS-preference block carries the same dark values,
// so all three routes to a theme agree.
func tokenSets(t *testing.T) (light, dark map[string]string) {
	t.Helper()
	token := familyTokenBlock(t)
	block := func(sel string) string {
		i := strings.Index(token, sel)
		if i < 0 {
			t.Fatalf("token block has no %s", sel)
		}
		j := strings.Index(token[i:], "}")
		return token[i : i+j]
	}
	light = parseTokens(block(`:root[data-theme="light"]{`))
	dark = parseTokens(block(`:root[data-theme="dark"]{`))
	osDark := parseTokens(block(`:root:not([data-theme]){`))
	for k, v := range dark {
		if osDark[k] != v {
			t.Errorf("prefers-color-scheme dark %s = %q, explicit dark = %q", k, osDark[k], v)
		}
	}
	if len(light) != 28 || len(dark) != 28 {
		t.Fatalf("parsed too few tokens: light=%d dark=%d", len(light), len(dark))
	}
	return light, dark
}

// blend returns fg over bg at alpha, for the 10 percent chart area fill.
func blend(fg, bg [3]float64, alpha float64) [3]float64 {
	var out [3]float64
	for i := range out {
		out[i] = fg[i]*alpha + bg[i]*(1-alpha)
	}
	return out
}

// TestConsoleV3_AAContrastPairsHold checks each Orbit reference pair against
// the shipped palette, including navigation, status and action labels.
// Keep the WCAG floors independent of the exact palette ratios.
func TestConsoleV3_AAContrastPairsHold(t *testing.T) {
	light, dark := tokenSets(t)
	type pair struct {
		fg, bg       string
		wantL, wantD float64 // Orbit reference ratios
		min          float64 // 4.5 for text, 3 for meaningful graphics
	}
	pairs := []pair{
		{"t2o-fg", "t2o-bg", 14.46, 17.29, 4.5},
		{"t2o-fg", "t2o-surface", 14.46, 14.80, 4.5},
		{"t2o-fg", "t2o-raised", 14.46, 12.61, 4.5},
		{"t2o-fg", "t2o-hover", 13.09, 12.92, 4.5},
		{"t2o-fg-soft", "t2o-surface", 7.55, 12.79, 4.5},
		{"t2o-fg-muted", "t2o-surface", 7.14, 9.19, 4.5},
		{"t2o-fg-muted", "t2o-raised", 7.14, 7.83, 4.5},
		{"t2o-fg-muted", "t2o-bg", 7.14, 10.74, 4.5},
		{"t2o-accent", "t2o-bg", 7.05, 11.79, 4.5},
		{"t2o-accent", "t2o-surface", 7.05, 10.10, 4.5}, // series-1 and the row marker too
		{"t2o-accent", "t2o-raised", 7.05, 8.60, 4.5},
		{"t2o-on-accent", "t2o-accent", 7.05, 11.79, 4.5},
		{"t2o-accent-hover", "t2o-surface", 9.77, 10.97, 4.5},
		{"t2o-ok", "t2o-surface", 7.90, 10.47, 4.5},
		{"t2o-warn", "t2o-surface", 7.89, 10.69, 4.5}, // series-3 too
		{"t2o-fail", "t2o-surface", 7.34, 8.62, 4.5},  // row marker too
		{"t2o-ok", "t2o-bg", 7.90, 12.22, 4.5},
		{"t2o-warn", "t2o-bg", 7.89, 12.49, 4.5},
		{"t2o-fail", "t2o-bg", 7.34, 10.07, 4.5},
		{"t2o-fg", "t2o-accent-soft", 12.26, 11.41, 4.5},
		{"t2o-fg-soft", "t2o-accent-soft", 6.40, 9.86, 4.5},
		// State words in hovered (raised) rows.
		{"t2o-ok", "t2o-raised", 7.90, 8.92, 4.5},
		{"t2o-warn", "t2o-raised", 7.89, 9.11, 4.5},
		{"t2o-fail", "t2o-raised", 7.34, 7.35, 4.5},
		{"t2o-fg-soft", "t2o-raised", 7.55, 10.90, 4.5},
		{"t2o-on-nav", "t2o-nav", 11.76, 14.62, 4.5},
		{"t2o-on-nav-selected", "t2o-nav-selected", 9.60, 9.60, 4.5},
		{"t2o-on-action", "t2o-action", 9.42, 9.42, 4.5},
		{"t2o-ok", "t2o-ok-bg", 7.01, 8.10, 4.5},
		{"t2o-warn", "t2o-warn-bg", 7.02, 8.66, 4.5},
		{"t2o-fail", "t2o-fail-bg", 6.39, 7.22, 4.5},
		// Recorded exception: a bar trough is structure, its value also printed as text.
		{"t2o-accent", "t2o-track", 4.56, 5.33, 3},
	}
	for _, p := range pairs {
		for theme, set := range map[string]map[string]string{"light": light, "dark": dark} {
			fg, bg := set[p.fg], set[p.bg]
			if fg == "" || bg == "" {
				t.Fatalf("%s: token missing for %s on %s", theme, p.fg, p.bg)
			}
			got := contrast(hexRGB(t, fg), hexRGB(t, bg))
			want := p.wantL
			if theme == "dark" {
				want = p.wantD
			}
			// Orbit defines hex values. Allow only the two-decimal rounding error.
			if math.Abs(got-want) > 0.005 {
				t.Errorf("%s %s on %s = %.2f, Orbit records %.2f", theme, p.fg, p.bg, got, want)
			}
			if got < p.min {
				t.Errorf("%s %s on %s = %.2f, below the %.1f floor", theme, p.fg, p.bg, got, p.min)
			}
		}
	}
	// Series 1 on its own area fill (10 percent of series-1 over the surface) is
	// a graphic: the spec requires 3:1.
	for theme, set := range map[string]map[string]string{"light": light, "dark": dark} {
		surface := hexRGB(t, set["t2o-surface"])
		fill := blend(hexRGB(t, set["t2o-accent"]), surface, 0.10)
		got := contrast(hexRGB(t, set["t2o-accent"]), fill)
		if got < 3 {
			t.Errorf("%s series-1 on its area fill = %.2f, want at least 3", theme, got)
		}
	}
}

func TestConsoleV3_SmallChartStandard(t *testing.T) {
	page := readRepoFile(t, "internal/admin/page.html.tmpl")
	for _, want := range []string{
		// Shared chart tokens and frozen geometry.
		"--t2o-chart-grid:var(--t2o-line)", "--t2o-chart-axis:var(--t2o-fg-muted)",
		"--t2o-series-1:var(--t2o-accent)", "--t2o-series-2:var(--t2o-fg)", "--t2o-series-3:var(--t2o-warn)",
		"--t2o-chart-area:0.10", "--t2o-chart-h:110px", "--t2o-spark-w:100px", "--t2o-spark-h:22px",
		"var PAD_L=44, PAD_R=8, PAD_T=8, PAD_B=14;",
		// Three gridlines, value labels in the gutter at x=4, 9px mono.
		"[0,0.5,1].forEach", "x:4,y:y+3", "font-size:9px",
		// Stroke patterns carry the series when color cannot.
		".s2{stroke:var(--t2o-series-2);stroke-width:1.5;stroke-dasharray:4 3}",
		".s3{stroke:var(--t2o-series-3);stroke-width:1.6;stroke-dasharray:1 3}",
		// Three series at most; area only for exactly one series.
		".slice(0,3)", "if(series.length===1){",
		// Inline legend and the two non-chart states.
		"function chartLegend", "'collecting, '+maxLen+' of 2 samples'", "'s-ring',offMsg",
		// Crosshair and sampled-point dot.
		"'class':'cross'", "r:2.5",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("small-chart standard: page missing %q", want)
		}
	}
	// The unconditional first-series area of the old chart must be gone.
	if strings.Contains(page, "if(si===0){") {
		t.Error("area fill is still drawn for the first series of a multi-series chart")
	}
	// Every chart has a legend slot above it.
	for _, id := range []string{"Goroutines", "Heap", "GC", "Emit", "Card", "Failing", "Duration"} {
		if !strings.Contains(page, `id="lg`+id+`"`) {
			t.Errorf("chart %s has no legend element", id)
		}
	}
}

func TestConsoleV3_TableScrollContainsHiddenTrendLabels(t *testing.T) {
	// Both initial renders and live refreshes put an absolutely positioned
	// fallback label in the trend column. It needs a containing block inside
	// the table's overflow clip.
	page := renderString(t, Status{})
	rule := regexp.MustCompile(`(?m)^\s*\.table-scroll\s*\{([^}]+)\}`).FindStringSubmatch(page)
	if len(rule) < 2 || !regexp.MustCompile(`(?:^|;)\s*position\s*:\s*relative\s*(?:;|$)`).MatchString(rule[1]) {
		t.Error("table scroll wrapper does not contain absolutely positioned trend labels")
	}
}

func TestSparkline_FamilyGeometry(t *testing.T) {
	got := string(sparkline([]int64{3, 9, 1, 7}))
	if !strings.Contains(got, `viewBox="0 0 100 22"`) {
		t.Errorf("sparkline = %q, want a 100x22 viewBox", got)
	}
	// y stays inside 0..22: the minimum sits on the baseline, the maximum on the top edge.
	if !strings.Contains(got, ",22.0") || !strings.Contains(got, ",0.0") {
		t.Errorf("sparkline = %q, want points spanning y 0..22", got)
	}
	if !strings.Contains(readRepoFile(t, "internal/admin/page.html.tmpl"), "svg.spark polyline{vector-effect:non-scaling-stroke}") {
		t.Error("sparkline stroke is not non-scaling")
	}
}

func TestConsoleV3_ForcedColorsMarksActiveTabAndOutcomeTicks(t *testing.T) {
	page := renderString(t, Status{})
	media := regexp.MustCompile(`@media\s*\(forced-colors\s*:\s*active\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}`).FindStringSubmatch(page)
	if len(media) < 2 {
		t.Fatal("console has no forced-colors styles for the active tab and outcome ticks")
	}
	active := regexp.MustCompile(`\.tab-btn\.active\s*\{[^}]*background\s*:\s*(?:Highlight|SelectedItem)\s*;`)
	if !active.MatchString(media[1]) {
		t.Error("active tab does not use a system selection colour in forced-colors mode")
	}
	ticks := regexp.MustCompile(`\.outcome i\s*,\s*\.outcome i\.f\s*\{[^}]*background\s*:\s*CanvasText\b`)
	if !ticks.MatchString(media[1]) {
		t.Error("pass and fail ticks do not both use a contrasting system fill in forced-colors mode")
	}
}

func TestOutcomeStrip_PlainTextCountAccompaniesTheStrip(t *testing.T) {
	got := string(outcomeStrip([]bool{true, false, true, true, false}))
	if !strings.Contains(got, "2 of 5 failed") {
		t.Errorf("outcomeStrip = %q, want a plain-text failure count", got)
	}
}

func TestHeadroomClassRamp(t *testing.T) {
	for pct, want := range map[float64]string{100: "ok", 60.1: "ok", 60: "warn", 20: "warn", 19.9: "err", 0: "err"} {
		if got := headroomClass(pct); got != want {
			t.Errorf("headroomClass(%v) = %q, want %q", pct, got, want)
		}
	}
}

func TestHeadroomGlyphsMatchRamp(t *testing.T) {
	page := readRepoFile(t, "internal/admin/page.html.tmpl")
	for pct, want := range map[float64]string{100: "", 60.1: "", 60: "i-warning", 20: "i-warning", 19.9: "i-warning-circle", 0: "i-warning-circle"} {
		got := headroomGlyphName(pct)
		if got != want {
			t.Errorf("headroomGlyphName(%v) = %q, want %q", pct, got, want)
		}
		if got != "" && !strings.Contains(page, fmt.Sprintf("<symbol id=%q", got)) {
			t.Errorf("icon sprite has no symbol %q", got)
		}
	}
}

func TestOutcomeStrip_TicksDifferByHeightAndBottomAlign(t *testing.T) {
	page := readRepoFile(t, "internal/admin/page.html.tmpl")
	for _, want := range []string{
		".outcome{display:inline-flex;gap:2px;align-items:flex-end;height:13px;",
		".outcome i{width:4px;height:6px;",
		".outcome i.f{height:13px;background:var(--t2o-fail)}",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing outcome tick shape CSS %q", want)
		}
	}
}

// Every availability state, and every health class, maps to a shape or icon.
func TestStateGlyphsCoverEveryAvailabilityState(t *testing.T) {
	want := map[availability.State]string{
		availability.StateHealthy:       "s-circle",
		availability.StateHealthyEmpty:  "s-circle",
		availability.StateLimited:       "i-warning",
		availability.StateDegraded:      "i-warning",
		availability.StateBlocked:       "i-prohibit",
		availability.StateFailed:        "i-warning-circle",
		availability.StateStartupFailed: "i-warning-circle",
		availability.StateCovered:       "i-arrows-split",
		availability.StateDisabled:      "s-ring",
		availability.StateStarting:      "s-ring",
	}
	page := readRepoFile(t, "internal/admin/page.html.tmpl")
	for state, glyph := range want {
		if got := stateGlyphName(string(state)); got != glyph {
			t.Errorf("stateGlyphName(%q) = %q, want %q", state, got, glyph)
		}
		if !strings.Contains(page, fmt.Sprintf("<symbol id=%q", glyph)) {
			t.Errorf("icon sprite has no symbol %q", glyph)
		}
	}
	if stateGlyphName("a_future_state") != "s-ring" {
		t.Error("an unknown state must read as the hollow ring")
	}
	for class, shape := range map[string]string{"ok": "s-circle", "err": "s-diamond", "pending": "s-ring"} {
		if got := shapeName(class); got != shape {
			t.Errorf("shapeName(%q) = %q, want %q", class, got, shape)
		}
	}
}

// A failing row carries the 2px inset marker plus a word in its State cell; it
// is no longer a tinted row.
func TestConsoleV3_FailingRowUsesMarkerNotTint(t *testing.T) {
	body := renderString(t, richStatus())
	if !strings.Contains(body, `<tr class="t2o-row--alert">`) {
		t.Error("failing collector row has no row marker")
	}
	if strings.Contains(body, "rgba(") {
		t.Error("page still carries a saturated rgba() fill")
	}
	if strings.Contains(body, "tr.bad") || strings.Contains(body, `class="bad"`) {
		t.Error("tinted bad-row treatment is still present")
	}
}

func TestConsoleV3_ChromeKeepsIDsAndGainsTabRoles(t *testing.T) {
	body := renderString(t, richStatus())
	for _, want := range []string{
		`role="tablist"`, `role="tab"`, `role="tabpanel"`, "aria-selected",
		`id="healthBadge"`, `id="readinessBadge"`, `id="healthReasons"`, `id="staleBanner"`,
		`id="generatedAt"`, `id="updatedAgo"`, `id="pauseBtn"`, `id="refreshNow"`,
		`id="ruHealth"`, `id="ruReadiness"`, `id="ruTenants"`, `id="ruEnabled"`, `id="ruFailing"`, `id="ruPending"`,
		`href="/_static/fonts/space-grotesk-latin.woff2"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
}

func TestConsoleV3_LiveRegionAnnouncer(t *testing.T) {
	s := New(config.AdminConfig{Enabled: true, Addr: "127.0.0.1:0"}, nil, nil, nil, nil, nil, nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", w.Code)
	}
	for name, body := range map[string]string{
		"GET /":       w.Body.String(),
		"rich status": renderString(t, richStatus()),
	} {
		if count := strings.Count(body, `id="announcer"`); count != 1 {
			t.Errorf("%s: id=\"announcer\" count = %d, want 1", name, count)
		}
		announcerTag := regexp.MustCompile(`<div[^>]*id="announcer"[^>]*>`).FindString(body)
		if announcerTag == "" {
			t.Fatalf("%s: missing #announcer div", name)
		}
		for _, want := range []string{`role="status"`, `aria-live="polite"`, `aria-atomic="true"`, `class="sr-only"`} {
			if !strings.Contains(announcerTag, want) {
				t.Errorf("%s: #announcer tag %q missing %s", name, announcerTag, want)
			}
		}
		for _, id := range []string{"staleBanner", "healthReasons", "filterCount"} {
			tag := regexp.MustCompile(`<[^>]*id="` + id + `"[^>]*>`).FindString(body)
			if tag == "" {
				t.Fatalf("%s: missing #%s", name, id)
			}
			for _, forbidden := range []string{"aria-live", `role="status"`, `role="alert"`} {
				if strings.Contains(tag, forbidden) {
					t.Errorf("%s: #%s tag %q must not carry %s", name, id, tag, forbidden)
				}
			}
		}
		if strings.Contains(body, `role="alert"`) || strings.Contains(body, `aria-live="assertive"`) {
			t.Errorf("%s: page must not define an assertive live region", name)
		}
	}
}

// Each visible font must work without an external asset server, including on
// a first visit to a page whose data needs a less common character range.
func TestConsoleV3_RenderedFontURLsResolve(t *testing.T) {
	page := renderString(t, richStatus())
	s := New(config.AdminConfig{Enabled: true, Addr: "127.0.0.1:0"}, nil, nil, nil, nil, nil, nil)
	want := map[string]bool{
		"space-grotesk-latin.woff2":      true,
		"space-grotesk-latin-ext.woff2":  true,
		"space-grotesk-vietnamese.woff2": true,
	}
	for _, match := range reURLFunc.FindAllStringSubmatch(page, -1) {
		url := match[1]
		if !strings.HasPrefix(url, consoleFontPrefix) {
			continue
		}
		name := strings.TrimPrefix(url, consoleFontPrefix)
		if !want[name] {
			t.Errorf("unexpected font request %s", name)
		}
		delete(want, name)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		if w.Code != http.StatusOK || w.Body.String() != readRepoFile(t, "internal/admin/fonts/"+name) {
			t.Errorf("GET %s did not serve the requested font", name)
		}
	}
	for name := range want {
		t.Errorf("page has no font source for %s", name)
	}
}

func htmlAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

func htmlHasClass(n *html.Node, cls string) bool {
	val, ok := htmlAttr(n, "class")
	if !ok {
		return false
	}
	for _, c := range strings.Fields(val) {
		if c == cls {
			return true
		}
	}
	return false
}

func htmlText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.TrimSpace(b.String())
}

func TestConsoleV3_SemanticHeadingsScrollRegionsConfigDLAndSkipLink(t *testing.T) {
	tr, reg := runOnceAndTrack(t, "devices", nil)
	lim := fakeLimiter{headroom: []graphclient.WorkloadHeadroom{
		{TenantID: "tenant-a", Workload: graphclient.WorkloadReporting, LimitPerSec: 0.5, Burst: 5, Tokens: 4},
	}}
	card := telemetry.NewCardinalityTrackerWithCap(10)
	for i := range 9 {
		card.Observe("graph2otel.users.total", telemetry.Attrs{"tenant": fmt.Sprintf("t-%d", i)})
	}
	card.Report(telemetrytest.New().Emitter())

	rate := int64(1)
	provider := &fakeCapacityTelemetryStatus{
		volume: []telemetry.VolumeRow{{
			Attribution: telemetry.Attribution{
				TenantID:     "tenant-a",
				Collector:    "devices",
				Transport:    telemetry.TransportGraph,
				TrafficClass: telemetry.TrafficClassSteadyState,
			},
			SourceRecords: 10,
			MetricPoints:  5,
			LogPoints:     2,
		}},
		transport: telemetry.OTLPTransportSnapshot{
			Metrics: telemetry.OTLPTransportSignal{PayloadBytes: 100},
			Logs:    telemetry.OTLPTransportSignal{PayloadBytes: 200},
		},
	}
	cfg := &config.Config{
		LogLevel:      "info",
		CheckpointDir: "/tmp/ckpt",
		OTLP:          config.OTLPConfig{Protocol: "grpc", Endpoint: "https://otlp.example.invalid"},
		Cardinality:   config.CardinalityConfig{PerMetricLimit: 10},
		Collectors:    map[string]config.CollectorConfig{"devices": {Interval: 5 * time.Minute}},
		Tenants:       []config.TenantConfig{{TenantID: "tenant-a", ClientID: "client-1"}},
		Cost:          *testCostConfig(2*time.Minute, 1000, &rate, &rate, &rate, &rate),
		Admin:         config.AdminConfig{Enabled: true, Addr: "127.0.0.1:0"},
	}

	s := New(cfg.Admin, []CollectorSource{{TenantID: "tenant-a", Registry: reg, Status: tr}}, nil, lim, cfg, card, provider)
	clk := newStepClock()
	s.trend.now = clk.now
	s.trend.sample()
	provider.volume[0].SourceRecords = 12
	provider.volume[0].MetricPoints = 8
	provider.transport.Metrics.PayloadBytes = 120
	clk.advance(2 * time.Minute)
	s.trend.sample()

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", w.Code)
	}
	body := w.Body.String()

	if strings.Contains(body, `<div class="sub-h"`) {
		t.Error("rendered GET / still contains <div class=\"sub-h\">")
	}
	if strings.Contains(body, `<div class="kv"`) {
		t.Error("rendered GET / still contains <div class=\"kv\">")
	}

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse GET / HTML: %v", err)
	}

	byID := map[string]*html.Node{}
	var (
		subHeadings      []*html.Node
		scrollRegions    []*html.Node
		dlKVs            []*html.Node
		mainEl           *html.Node
		firstFocusableEl *html.Node
	)
	inBody := false
	isFocusable := func(n *html.Node) bool {
		if n.Type != html.ElementNode {
			return false
		}
		if tb, ok := htmlAttr(n, "tabindex"); ok && tb != "" {
			return true
		}
		switch n.Data {
		case "a":
			_, ok := htmlAttr(n, "href")
			return ok
		case "button", "input", "select", "textarea":
			_, disabled := htmlAttr(n, "disabled")
			return !disabled
		}
		return false
	}

	var walk func(*html.Node, bool)
	walk = func(n *html.Node, insideBody bool) {
		if n.Type == html.ElementNode {
			if n.Data == "body" {
				insideBody = true
			}
			if id, ok := htmlAttr(n, "id"); ok && id != "" {
				byID[id] = n
			}
			if insideBody && firstFocusableEl == nil && isFocusable(n) {
				firstFocusableEl = n
			}
			if htmlHasClass(n, "sub-h") {
				subHeadings = append(subHeadings, n)
			}
			if htmlHasClass(n, "table-scroll") {
				if _, ok := htmlAttr(n, "tabindex"); ok {
					scrollRegions = append(scrollRegions, n)
				}
			}
			if n.Data == "dl" && htmlHasClass(n, "kv") {
				dlKVs = append(dlKVs, n)
			}
			if n.Data == "main" {
				mainEl = n
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, insideBody)
		}
	}
	walk(doc, inBody)

	if firstFocusableEl == nil || firstFocusableEl.Data != "a" {
		t.Fatalf("first focusable element = %v, want skip-link <a>", firstFocusableEl)
	}
	if href, _ := htmlAttr(firstFocusableEl, "href"); href != "#main" {
		t.Errorf("first focusable link href = %q, want #main", href)
	}
	if !htmlHasClass(firstFocusableEl, "skip-link") {
		t.Errorf("first focusable link missing skip-link class")
	}
	if mainEl == nil {
		t.Fatal("missing <main> element")
	}
	if id, _ := htmlAttr(mainEl, "id"); id != "main" {
		t.Errorf("<main> id = %q, want main", id)
	}
	if tb, _ := htmlAttr(mainEl, "tabindex"); tb != "-1" {
		t.Errorf("<main> tabindex = %q, want -1", tb)
	}

	if len(subHeadings) < 10 {
		t.Fatalf("expected >=10 .sub-h headings, got %d", len(subHeadings))
	}
	for _, h := range subHeadings {
		if h.Data != "h2" && h.Data != "h3" {
			t.Errorf(".sub-h element <%s> (%q) must be h2 or h3", h.Data, htmlText(h))
		}
	}

	if len(scrollRegions) != 8 {
		t.Fatalf("focusable .table-scroll count = %d, want 8", len(scrollRegions))
	}
	for _, r := range scrollRegions {
		if role, _ := htmlAttr(r, "role"); role != "region" {
			t.Errorf(".table-scroll role = %q, want region", role)
		}
		label, hasLabel := htmlAttr(r, "aria-label")
		labelledBy, hasLabelledBy := htmlAttr(r, "aria-labelledby")
		switch {
		case hasLabel && strings.TrimSpace(label) != "":
		case hasLabelledBy && strings.TrimSpace(labelledBy) != "":
			target := byID[labelledBy]
			if target == nil || htmlText(target) == "" {
				t.Errorf(".table-scroll aria-labelledby=%q does not resolve to non-empty element", labelledBy)
			}
		default:
			t.Errorf(".table-scroll missing accessible name (aria-label or aria-labelledby)")
		}
	}

	if len(dlKVs) != 3 {
		t.Fatalf("<dl class=\"kv\"> count = %d, want 3", len(dlKVs))
	}
	for _, dl := range dlKVs {
		var rows int
		for c := dl.FirstChild; c != nil; c = c.NextSibling {
			if c.Type != html.ElementNode {
				continue
			}
			if c.Data != "div" || !htmlHasClass(c, "kvr") {
				t.Errorf("<dl class=\"kv\"> child <%s> is not <div class=\"kvr\">", c.Data)
				continue
			}
			rows++
			var hasDT, hasDD bool
			for gc := c.FirstChild; gc != nil; gc = gc.NextSibling {
				if gc.Type == html.ElementNode && gc.Data == "dt" && htmlHasClass(gc, "kk") {
					hasDT = true
				}
				if gc.Type == html.ElementNode && gc.Data == "dd" && htmlHasClass(gc, "kvv") {
					hasDD = true
				}
			}
			if !hasDT || !hasDD {
				t.Errorf(".kvr row missing <dt class=\"kk\"> or <dd class=\"kvv\">")
			}
		}
		if rows == 0 {
			t.Errorf("<dl class=\"kv\"> has zero .kvr rows")
		}
	}

	tmpl := readRepoFile(t, "internal/admin/page.html.tmpl")
	if strings.Contains(tmpl, `el('div',{'class':'sub-h'})`) {
		t.Error("JS rebuild helpers still emit div.sub-h")
	}
	for _, want := range []string{
		"function rebuildTenants",
		"el('h2',{'class':'sub-h'})",
		"function rebuildThrottle",
		"el('h3',{'class':'sub-h'})",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("template missing %q", want)
		}
	}
}

func TestConsoleV3_ChartWrappersAndReadinessReasonAccessibility(t *testing.T) {
	body := renderString(t, richStatus())
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	byID := map[string]*html.Node{}
	var wraps []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if id, ok := htmlAttr(n, "id"); ok && id != "" {
				byID[id] = n
			}
			if htmlHasClass(n, "chart-wrap") {
				wraps = append(wraps, n)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	if len(wraps) != 7 {
		t.Fatalf(".chart-wrap count = %d, want 7", len(wraps))
	}

	wantCharts := map[string]string{
		"chGoroutines": "Goroutines",
		"chHeap":       "Heap in use",
		"chGC":         "GC rate",
		"chEmit":       "Emitted to SDK",
		"chCard":       "Active series",
		"chFailing":    "Collectors failing",
		"chDuration":   "Mean run duration",
	}
	seenCharts := map[string]bool{}
	for _, w := range wraps {
		if tb, _ := htmlAttr(w, "tabindex"); tb != "0" {
			t.Errorf(".chart-wrap tabindex = %q, want 0", tb)
		}
		if role, _ := htmlAttr(w, "role"); role != "group" {
			t.Errorf(".chart-wrap role = %q, want group", role)
		}
		var accName string
		if label, ok := htmlAttr(w, "aria-label"); ok && strings.TrimSpace(label) != "" {
			accName = strings.TrimSpace(label)
		} else if labelledBy, ok := htmlAttr(w, "aria-labelledby"); ok && strings.TrimSpace(labelledBy) != "" {
			target := byID[labelledBy]
			if target == nil || htmlText(target) == "" {
				t.Errorf(".chart-wrap aria-labelledby=%q does not resolve to non-empty element", labelledBy)
			} else {
				accName = htmlText(target)
			}
		} else {
			t.Error(".chart-wrap missing accessible name (aria-label or aria-labelledby)")
		}

		var svgID string
		for c := w.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "svg" {
				svgID, _ = htmlAttr(c, "id")
				break
			}
		}
		if svgID == "" {
			t.Errorf(".chart-wrap missing child <svg> with id")
			continue
		}
		seenCharts[svgID] = true
		if wantTitle, ok := wantCharts[svgID]; !ok {
			t.Errorf("unexpected chart id %q", svgID)
		} else if accName != wantTitle {
			t.Errorf("chart %s accessible name = %q, want %q", svgID, accName, wantTitle)
		}
	}
	for id := range wantCharts {
		if !seenCharts[id] {
			t.Errorf("missing .chart-wrap for %s", id)
		}
	}

	for _, tc := range []struct {
		name        string
		readiness   ReadinessStatus
		wantVisible bool
	}{
		{
			name: "not ready renders visible reason below ruReadiness",
			readiness: ReadinessStatus{
				Ready:  false,
				State:  readinessWaitingForFirstSuccess,
				Reason: "waiting for the first successful collector run",
			},
			wantVisible: true,
		},
		{
			name: "ready hides reason while keeping badge title",
			readiness: ReadinessStatus{
				Ready:  true,
				State:  readinessReady,
				Reason: "ready: at least one tenant has completed a successful collector run",
			},
			wantVisible: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := richStatus()
			st.Readiness = tc.readiness
			rendered := renderString(t, st)
			d, err := html.Parse(strings.NewReader(rendered))
			if err != nil {
				t.Fatalf("parse HTML: %v", err)
			}
			ids := map[string]*html.Node{}
			var collect func(*html.Node)
			collect = func(n *html.Node) {
				if n.Type == html.ElementNode {
					if id, ok := htmlAttr(n, "id"); ok && id != "" {
						ids[id] = n
					}
				}
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					collect(c)
				}
			}
			collect(d)

			badge := ids["readinessBadge"]
			if badge == nil {
				t.Fatal("missing #readinessBadge")
			}
			if title, _ := htmlAttr(badge, "title"); title != tc.readiness.Reason {
				t.Errorf("#readinessBadge title = %q, want %q", title, tc.readiness.Reason)
			}

			val := ids["ruReadiness"]
			reason := ids["ruReadinessReason"]
			if val == nil || reason == nil {
				t.Fatalf("missing #ruReadiness (%v) or #ruReadinessReason (%v)", val != nil, reason != nil)
			}
			if reason.Parent != val.Parent {
				t.Error("#ruReadinessReason must share .rc parent with #ruReadiness")
			}
			if htmlHasClass(reason, "rk") {
				t.Error("#ruReadinessReason must not use .rk (which has CSS order:-1)")
			}
			seenVal := false
			afterVal := false
			for c := val.Parent.FirstChild; c != nil; c = c.NextSibling {
				if c == val {
					seenVal = true
				}
				if c == reason && seenVal {
					afterVal = true
				}
			}
			if !afterVal {
				t.Error("#ruReadinessReason must follow #ruReadiness in DOM order")
			}
			_, isHidden := htmlAttr(reason, "hidden")
			if tc.wantVisible {
				if isHidden {
					t.Error("#ruReadinessReason must not be hidden when not ready")
				}
				if got := htmlText(reason); got != tc.readiness.Reason {
					t.Errorf("#ruReadinessReason text = %q, want %q", got, tc.readiness.Reason)
				}
			} else {
				if !isHidden {
					t.Error("#ruReadinessReason must be hidden when ready")
				}
				if got := htmlText(reason); got != "" {
					t.Errorf("#ruReadinessReason visible text = %q, want empty when ready", got)
				}
			}
		})
	}
}

func TestConsoleV3_ControlsTabBadgesAndLegendSemantics(t *testing.T) {
	var b strings.Builder
	m := pageModel{
		Status: richStatus(),
		Cardinality: CardinalityView{
			Offenders: []CardinalityMetric{{Metric: "graph2otel.users.total", Count: 9}},
		},
	}
	if err := render(&b, m); err != nil {
		t.Fatalf("render: %v", err)
	}
	doc, err := html.Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	byID := map[string]*html.Node{}
	var labeled []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if id, ok := htmlAttr(n, "id"); ok && id != "" {
				byID[id] = n
			}
			if _, ok := htmlAttr(n, "aria-label"); ok {
				labeled = append(labeled, n)
			} else if _, ok := htmlAttr(n, "aria-labelledby"); ok {
				labeled = append(labeled, n)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	refresh := byID["refreshNow"]
	if refresh == nil {
		t.Fatal("missing #refreshNow")
	}
	if refresh.Data != "button" {
		t.Errorf("#refreshNow element = <%s>, want <button>", refresh.Data)
	}
	if typ, _ := htmlAttr(refresh, "type"); typ != "button" {
		t.Errorf("#refreshNow type = %q, want button", typ)
	}
	if !htmlHasClass(refresh, "ctl") {
		t.Error("#refreshNow missing ctl class for adjacent chrome parity")
	}
	if got := htmlText(refresh); got != "refresh now" {
		t.Errorf("#refreshNow text = %q, want %q", got, "refresh now")
	}

	toggle := byID["themeToggle"]
	if toggle == nil {
		t.Fatal("missing #themeToggle")
	}
	if toggle.Data != "button" {
		t.Errorf("#themeToggle element = <%s>, want <button>", toggle.Data)
	}
	if typ, _ := htmlAttr(toggle, "type"); typ != "button" {
		t.Errorf("#themeToggle type = %q, want button", typ)
	}
	if _, hasPressed := htmlAttr(toggle, "aria-pressed"); hasPressed {
		t.Error("#themeToggle must not carry aria-pressed")
	}
	if got, _ := htmlAttr(toggle, "aria-label"); got != "Switch to dark theme" {
		t.Errorf("#themeToggle aria-label = %q, want %q", got, "Switch to dark theme")
	}
	if got, _ := htmlAttr(toggle, "title"); got != "Switch to dark theme" {
		t.Errorf("#themeToggle title = %q, want %q", got, "Switch to dark theme")
	}

	for _, tc := range []struct {
		id     string
		count  string
		suffix string
	}{
		{id: "tabFailing", count: "1", suffix: "failing collectors"},
		{id: "tabOffenders", count: "1", suffix: "high-cardinality offenders"},
	} {
		badge := byID[tc.id]
		if badge == nil {
			t.Fatalf("missing #%s", tc.id)
		}
		var srNode *html.Node
		for c := badge.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && htmlHasClass(c, "sr-only") {
				srNode = c
				break
			}
		}
		if srNode == nil {
			t.Errorf("#%s missing .sr-only label span", tc.id)
			continue
		}
		if got := htmlText(srNode); got != tc.suffix {
			t.Errorf("#%s .sr-only text = %q, want %q", tc.id, got, tc.suffix)
		}
		if got, want := htmlText(badge), tc.count+" "+tc.suffix; got != want {
			t.Errorf("#%s text = %q, want %q", tc.id, got, want)
		}
	}

	legend := byID["stateLegend"]
	if legend == nil {
		t.Fatal("missing #stateLegend")
	}
	if role, _ := htmlAttr(legend, "role"); role != "group" {
		t.Errorf("#stateLegend role = %q, want group", role)
	}
	if label, _ := htmlAttr(legend, "aria-label"); label != "Collector state legend" {
		t.Errorf("#stateLegend aria-label = %q, want %q", label, "Collector state legend")
	}

	for _, n := range labeled {
		if n.Data == "div" || n.Data == "span" {
			if role, _ := htmlAttr(n, "role"); role == "" {
				id, _ := htmlAttr(n, "id")
				t.Errorf("<%s id=%q> carries aria-label/aria-labelledby without an ARIA role", n.Data, id)
			}
		}
	}
}
