package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/config"
	"golang.org/x/net/html"
)

func ptrBool(v bool) *bool { return &v }

func ptrDuration(d time.Duration) *time.Duration { return &d }

func findTableByHeadingID(t *testing.T, doc *html.Node, headingID string) *html.Node {
	t.Helper()
	var table *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if table != nil {
			return
		}
		if n.Type == html.ElementNode && htmlHasClass(n, "table-scroll") {
			if by, ok := htmlAttr(n, "aria-labelledby"); ok && by == headingID {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.ElementNode && c.Data == "table" {
						table = c
						return
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if table == nil {
		t.Fatalf("missing table for heading %q", headingID)
	}
	return table
}

func tableHeadersAndRows(table *html.Node) ([]string, [][]string) {
	var headers []string
	var rows [][]string
	for section := table.FirstChild; section != nil; section = section.NextSibling {
		if section.Type != html.ElementNode {
			continue
		}
		switch section.Data {
		case "thead":
			for tr := section.FirstChild; tr != nil; tr = tr.NextSibling {
				if tr.Type == html.ElementNode && tr.Data == "tr" {
					for th := tr.FirstChild; th != nil; th = th.NextSibling {
						if th.Type == html.ElementNode && th.Data == "th" {
							headers = append(headers, htmlText(th))
						}
					}
				}
			}
		case "tbody":
			for tr := section.FirstChild; tr != nil; tr = tr.NextSibling {
				if tr.Type != html.ElementNode || tr.Data != "tr" {
					continue
				}
				var cells []string
				for td := tr.FirstChild; td != nil; td = td.NextSibling {
					if td.Type == html.ElementNode && td.Data == "td" {
						cells = append(cells, htmlText(td))
					}
				}
				rows = append(rows, cells)
			}
		}
	}
	return headers, rows
}

func TestConfigView_CollectorOverridesJSONAndHTML(t *testing.T) {
	cfg := &config.Config{
		LogLevel: "info",
		OTLP:     config.OTLPConfig{Protocol: "http", Endpoint: "https://otlp.example.invalid/otlp"},
		Collectors: map[string]config.CollectorConfig{
			"entra.signins.interactive": {
				Enabled:  ptrBool(true),
				Interval: 5 * time.Minute,
				Overlap:  ptrDuration(15 * time.Minute),
				Source:   "graph",
			},
			"entra.directory_audits": {
				Enabled: ptrBool(false),
				Source:  "blob",
			},
			"entra.risk": {
				Overlap: ptrDuration(30 * time.Minute),
			},
		},
		Tenants: []config.TenantConfig{
			{
				TenantID: "tenant-a",
				Collectors: map[string]config.CollectorConfig{
					"devices": {
						Enabled: ptrBool(false),
					},
					"entra.directory_audits": {
						Source: "eventhub",
					},
					"entra.signins.interactive": {
						Overlap: ptrDuration(20 * time.Minute),
					},
					"entra.signins.non_interactive": {
						Enabled:  ptrBool(true),
						Source:   "blob",
						Interval: 10 * time.Minute,
						Overlap:  ptrDuration(45 * time.Minute),
					},
				},
			},
			{
				TenantID: "tenant-b",
			},
		},
		Admin: config.AdminConfig{Enabled: true, Addr: ":0"},
	}

	s := New(cfg.Admin, nil, nil, nil, cfg, nil, nil)

	wJSON, rawJSON := serve(t, s, "/api/config.json")
	if wJSON.Code != http.StatusOK {
		t.Fatalf("GET /api/config.json = %d, want 200", wJSON.Code)
	}
	var got ConfigView
	if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
		t.Fatalf("unmarshal /api/config.json: %v", err)
	}

	if len(got.Collectors) != 3 {
		t.Fatalf("global Collectors = %+v, want 3 sorted entries", got.Collectors)
	}
	if got.Collectors[0].Name != "entra.directory_audits" || got.Collectors[0].Enabled == nil || *got.Collectors[0].Enabled ||
		got.Collectors[0].Source != "blob" || got.Collectors[0].Interval != "" || got.Collectors[0].Overlap != "" {
		t.Errorf("global collector[0] = %+v", got.Collectors[0])
	}
	if got.Collectors[1].Name != "entra.risk" || got.Collectors[1].Enabled != nil ||
		got.Collectors[1].Overlap != "30m0s" || got.Collectors[1].Interval != "" || got.Collectors[1].Source != "" {
		t.Errorf("global collector[1] = %+v", got.Collectors[1])
	}
	if got.Collectors[2].Name != "entra.signins.interactive" || got.Collectors[2].Enabled == nil || !*got.Collectors[2].Enabled ||
		got.Collectors[2].Interval != "5m0s" || got.Collectors[2].Overlap != "15m0s" || got.Collectors[2].Source != "graph" {
		t.Errorf("global collector[2] = %+v", got.Collectors[2])
	}

	if len(got.Tenants) != 2 || len(got.Tenants[0].Overrides) != 4 {
		t.Fatalf("tenant overrides = %+v, want 2 tenants with 4 overrides on tenant-a", got.Tenants)
	}
	tOverrides := got.Tenants[0].Overrides
	if tOverrides[0].Name != "devices" || tOverrides[0].Enabled == nil || *tOverrides[0].Enabled {
		t.Errorf("tenant override[0] = %+v", tOverrides[0])
	}
	if tOverrides[1].Name != "entra.directory_audits" || tOverrides[1].Source != "eventhub" {
		t.Errorf("tenant override[1] = %+v", tOverrides[1])
	}
	if tOverrides[2].Name != "entra.signins.interactive" || tOverrides[2].Overlap != "20m0s" {
		t.Errorf("tenant override[2] = %+v", tOverrides[2])
	}
	if tOverrides[3].Name != "entra.signins.non_interactive" || tOverrides[3].Enabled == nil || !*tOverrides[3].Enabled ||
		tOverrides[3].Source != "blob" || tOverrides[3].Interval != "10m0s" || tOverrides[3].Overlap != "45m0s" {
		t.Errorf("tenant override[3] = %+v", tOverrides[3])
	}

	wHTML, rawHTML := serve(t, s, "/")
	if wHTML.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", wHTML.Code)
	}
	doc, err := html.Parse(strings.NewReader(rawHTML))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}

	globalHeaders, globalRows := tableHeadersAndRows(findTableByHeadingID(t, doc, "configOverridesHeading"))
	wantGlobalHeaders := []string{"Collector", "Enabled", "Interval", "Overlap", "Source"}
	if strings.Join(globalHeaders, "|") != strings.Join(wantGlobalHeaders, "|") {
		t.Errorf("global overrides headers = %v, want %v", globalHeaders, wantGlobalHeaders)
	}
	wantGlobalRows := [][]string{
		{"entra.directory_audits", "disabled", "—", "—", "blob"},
		{"entra.risk", "—", "—", "30m0s", "—"},
		{"entra.signins.interactive", "enabled", "5m0s", "15m0s", "graph"},
	}
	if len(globalRows) != len(wantGlobalRows) {
		t.Fatalf("global overrides rows = %d, want %d", len(globalRows), len(wantGlobalRows))
	}
	for i, want := range wantGlobalRows {
		if strings.Join(globalRows[i], "|") != strings.Join(want, "|") {
			t.Errorf("global row %d = %v, want %v", i, globalRows[i], want)
		}
	}

	tenantHeaders, tenantRows := tableHeadersAndRows(findTableByHeadingID(t, doc, "configTenantsHeading"))
	wantTenantHeaders := []string{"Tenant", "Client ID", "Exclude self", "Blob ingest", "Event Hub ingest", "Collector overrides"}
	if strings.Join(tenantHeaders, "|") != strings.Join(wantTenantHeaders, "|") {
		t.Errorf("tenants headers = %v, want %v", tenantHeaders, wantTenantHeaders)
	}
	if len(tenantRows) != 2 {
		t.Fatalf("tenants rows = %d, want 2", len(tenantRows))
	}
	overrideCell := tenantRows[0][5]
	for _, want := range []string{
		"devices (disabled)",
		"entra.directory_audits (source=eventhub)",
		"entra.signins.interactive (overlap=20m0s)",
		"entra.signins.non_interactive (enabled, source=blob, interval=10m0s, overlap=45m0s)",
	} {
		if !strings.Contains(overrideCell, want) {
			t.Errorf("tenant-a overrides cell %q missing %q", overrideCell, want)
		}
	}
	if tenantRows[1][5] != "—" {
		t.Errorf("tenant-b overrides cell = %q, want —", tenantRows[1][5])
	}
}

func TestConfigView_GlobalSeriesLimitRendered(t *testing.T) {
	cases := []struct {
		name           string
		perMetric      int
		global         int
		wantPerMetric  string
		wantGlobalHTML string
	}{
		{
			name:           "configured global limit",
			perMetric:      5000,
			global:         100000,
			wantPerMetric:  "5,000",
			wantGlobalHTML: "100,000",
		},
		{
			name:           "zero global limit renders unlimited",
			perMetric:      0,
			global:         0,
			wantPerMetric:  "unlimited",
			wantGlobalHTML: "unlimited",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				LogLevel: "info",
				OTLP:     config.OTLPConfig{Protocol: "http", Endpoint: "https://otlp.example.invalid/otlp"},
				Cardinality: config.CardinalityConfig{
					PerMetricLimit: tc.perMetric,
					GlobalLimit:    tc.global,
				},
				Admin: config.AdminConfig{Enabled: true, Addr: ":0"},
			}
			s := New(cfg.Admin, nil, nil, nil, cfg, nil, nil)

			wJSON, rawJSON := serve(t, s, "/api/config.json")
			if wJSON.Code != http.StatusOK {
				t.Fatalf("GET /api/config.json = %d, want 200", wJSON.Code)
			}
			var got ConfigView
			if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
				t.Fatalf("unmarshal /api/config.json: %v", err)
			}
			if got.Cardinality.GlobalLimit != tc.global {
				t.Errorf("Cardinality.GlobalLimit = %d, want %d", got.Cardinality.GlobalLimit, tc.global)
			}

			wHTML, rawHTML := serve(t, s, "/")
			if wHTML.Code != http.StatusOK {
				t.Fatalf("GET / = %d, want 200", wHTML.Code)
			}
			doc, err := html.Parse(strings.NewReader(rawHTML))
			if err != nil {
				t.Fatalf("parse HTML: %v", err)
			}

			kv := map[string]string{}
			var walk func(*html.Node)
			walk = func(n *html.Node) {
				if n.Type == html.ElementNode && n.Data == "div" && htmlHasClass(n, "kvr") {
					var k, v string
					for c := n.FirstChild; c != nil; c = c.NextSibling {
						if c.Type == html.ElementNode && c.Data == "dt" {
							k = htmlText(c)
						}
						if c.Type == html.ElementNode && c.Data == "dd" {
							v = htmlText(c)
						}
					}
					if k != "" {
						kv[k] = v
					}
				}
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
			}
			walk(doc)

			if gotVal, ok := kv["Per-metric series limit (per_metric_limit)"]; !ok || gotVal != tc.wantPerMetric {
				t.Errorf("per_metric_limit rendered = %q (present=%v), want %q", gotVal, ok, tc.wantPerMetric)
			}
			if gotVal, ok := kv["Global series limit (global_limit)"]; !ok || gotVal != tc.wantGlobalHTML {
				t.Errorf("global_limit rendered = %q (present=%v), want %q", gotVal, ok, tc.wantGlobalHTML)
			}
		})
	}
}

func TestConfigView_EventHubIngestPresenceOnlyAndNonLeak(t *testing.T) {
	const (
		sentinelNamespace = "sentinel-eh-ns-do-not-leak.servicebus.windows.net"
		sentinelHub       = "sentinel-eh-entity-path-do-not-leak"
		sentinelGroup     = "sentinel-eh-consumer-group-do-not-leak"
		sentinelConnFile  = "/run/secrets/sentinel-eh-connection-string-file"
		sentinelBlobURL   = "https://sentinelblobdo-not-leak.blob.core.windows.net"
		sentinelPartialNS = "partial-eh-ns-do-not-leak.servicebus.windows.net"
	)

	cfg := &config.Config{
		LogLevel: "info",
		OTLP:     config.OTLPConfig{Protocol: "http", Endpoint: "https://otlp.example.invalid/otlp"},
		Tenants: []config.TenantConfig{
			{
				TenantID: "tenant-eh",
				BlobIngest: config.BlobIngestConfig{
					AccountURL: sentinelBlobURL,
				},
				EventHubIngest: config.EventHubIngestConfig{
					Namespace:            sentinelNamespace,
					Hub:                  sentinelHub,
					ConsumerGroup:        sentinelGroup,
					ConnectionStringFile: sentinelConnFile,
				},
			},
			{
				TenantID: "tenant-partial-eh",
				EventHubIngest: config.EventHubIngestConfig{
					Namespace: sentinelPartialNS,
				},
			},
			{
				TenantID: "tenant-plain",
			},
		},
		Admin: config.AdminConfig{Enabled: true, Addr: ":0"},
	}

	s := New(cfg.Admin, nil, nil, nil, cfg, nil, nil)

	wJSON, rawJSON := serve(t, s, "/api/config.json")
	if wJSON.Code != http.StatusOK {
		t.Fatalf("GET /api/config.json = %d, want 200", wJSON.Code)
	}

	forbiddenValues := []string{
		sentinelNamespace,
		sentinelHub,
		sentinelGroup,
		sentinelConnFile,
		sentinelBlobURL,
		sentinelPartialNS,
	}
	for _, secretVal := range forbiddenValues {
		if strings.Contains(rawJSON, secretVal) {
			t.Fatalf("/api/config.json leaked sensitive ingest value %q", secretVal)
		}
	}

	var got ConfigView
	if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
		t.Fatalf("unmarshal /api/config.json: %v", err)
	}
	if len(got.Tenants) != 3 {
		t.Fatalf("Tenants = %d, want 3", len(got.Tenants))
	}
	if !got.Tenants[0].BlobIngest || !got.Tenants[0].EventHubIngest {
		t.Errorf("tenant-eh presence = %+v, want blob=true event_hub=true", got.Tenants[0])
	}
	if got.Tenants[1].BlobIngest || !got.Tenants[1].EventHubIngest {
		t.Errorf("tenant-partial-eh presence = %+v, want blob=false event_hub=true", got.Tenants[1])
	}
	if got.Tenants[2].BlobIngest || got.Tenants[2].EventHubIngest {
		t.Errorf("tenant-plain presence = %+v, want blob=false event_hub=false", got.Tenants[2])
	}

	var rawMap struct {
		Tenants []map[string]any `json:"tenants"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &rawMap); err != nil {
		t.Fatalf("unmarshal raw tenant map: %v", err)
	}
	for _, forbiddenKey := range []string{
		"namespace",
		"hub",
		"consumer_group",
		"connection_string",
		"connection_string_file",
		"account_url",
		"endpoint",
	} {
		for i, tm := range rawMap.Tenants {
			if _, exists := tm[forbiddenKey]; exists {
				t.Errorf("tenant[%d] JSON unexpectedly serialized key %q", i, forbiddenKey)
			}
		}
	}
	if _, exists := rawMap.Tenants[2]["event_hub_ingest"]; exists {
		t.Errorf("tenant-plain unexpectedly serialized false event_hub_ingest despite omitempty")
	}

	wHTML, rawHTML := serve(t, s, "/")
	if wHTML.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", wHTML.Code)
	}
	for _, secretVal := range forbiddenValues {
		if strings.Contains(rawHTML, secretVal) {
			t.Fatalf("Config tab HTML leaked sensitive ingest value %q", secretVal)
		}
	}

	doc, err := html.Parse(strings.NewReader(rawHTML))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}
	_, tenantRows := tableHeadersAndRows(findTableByHeadingID(t, doc, "configTenantsHeading"))
	if len(tenantRows) != 3 {
		t.Fatalf("tenant rows = %d, want 3", len(tenantRows))
	}
	// Columns: Tenant | Client ID | Exclude self | Blob ingest | Event Hub ingest | Collector overrides
	if tenantRows[0][3] != "on" || tenantRows[0][4] != "on" {
		t.Errorf("tenant-eh blob/eventhub cells = %q / %q, want on / on", tenantRows[0][3], tenantRows[0][4])
	}
	if tenantRows[1][3] != "off" || tenantRows[1][4] != "on" {
		t.Errorf("tenant-partial-eh blob/eventhub cells = %q / %q, want off / on", tenantRows[1][3], tenantRows[1][4])
	}
	if tenantRows[2][3] != "off" || tenantRows[2][4] != "off" {
		t.Errorf("tenant-plain blob/eventhub cells = %q / %q, want off / off", tenantRows[2][3], tenantRows[2][4])
	}
}
