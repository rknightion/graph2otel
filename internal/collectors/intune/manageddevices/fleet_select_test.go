package manageddevices

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func parseSelectFields(t *testing.T, queryOrURL string) map[string]bool {
	t.Helper()
	parsed, err := url.Parse(queryOrURL)
	if err != nil {
		t.Fatalf("parse %q: %v", queryOrURL, err)
	}
	rawSelect := parsed.Query().Get("$select")
	if rawSelect == "" {
		t.Fatalf("%q missing $select query parameter", queryOrURL)
	}
	fields := map[string]bool{}
	for _, f := range strings.Split(rawSelect, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			fields[f] = true
		}
	}
	return fields
}

// selectProjectingGraph simulates Microsoft Graph OData $select filtering:
// only fields named in the request's $select query parameter are returned on
// each managedDevice row.
type selectProjectingGraph struct {
	overview string
	devices  []map[string]any
	calls    []string
}

func (g *selectProjectingGraph) RawGet(_ context.Context, rawURL string) ([]byte, error) {
	g.calls = append(g.calls, rawURL)
	if rawURL == overviewURL() {
		return []byte(g.overview), nil
	}
	if !strings.HasPrefix(rawURL, base+"/deviceManagement/managedDevices") {
		return nil, errors.New("unexpected url: " + rawURL)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	rawSelect := parsed.Query().Get("$select")
	selected := map[string]bool{}
	for _, f := range strings.Split(rawSelect, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			selected[f] = true
		}
	}
	projected := make([]map[string]any, 0, len(g.devices))
	for _, dev := range g.devices {
		row := make(map[string]any, len(selected))
		for k, v := range dev {
			if len(selected) == 0 || selected[k] {
				row[k] = v
			}
		}
		projected = append(projected, row)
	}
	return json.Marshal(map[string]any{"value": projected})
}

func (g *selectProjectingGraph) RawGetWithHeaders(ctx context.Context, rawURL string, _ map[string]string) ([]byte, error) {
	return g.RawGet(ctx, rawURL)
}

func TestManagedDevicesUnionSelectCoversCollectorFields(t *testing.T) {
	unionFields := parseSelectFields(t, collectors.ManagedDevicesUnionSelect)
	collectorFields := parseSelectFields(t, managedDevicesSelect)

	typ := reflect.TypeFor[managedDevice]()
	for i := range typ.NumField() {
		sf := typ.Field(i)
		jsonTag := strings.Split(sf.Tag.Get("json"), ",")[0]
		if jsonTag == "" || jsonTag == "-" {
			t.Fatalf("managedDevice.%s missing json tag", sf.Name)
		}
		if !collectorFields[jsonTag] {
			t.Errorf("managedDevicesSelect missing field %q (read by managedDevice.%s)", jsonTag, sf.Name)
		}
		if !unionFields[jsonTag] {
			t.Errorf("collectors.ManagedDevicesUnionSelect missing field %q (read by managedDevice.%s)", jsonTag, sf.Name)
		}
	}
}

func TestCollectWithCachingFleetFetcherPreservesAllProjectedFields(t *testing.T) {
	g := &selectProjectingGraph{
		overview: `{}`,
		devices: []map[string]any{
			{
				"id":                         "00000000-0000-0000-0000-000000000001",
				"complianceState":            "compliant",
				"operatingSystem":            "Windows",
				"isEncrypted":                true,
				"lastSyncDateTime":           "2026-07-15T11:30:00Z",
				"deviceName":                 "WORKSTATION-01",
				"serialNumber":               "SN-SYNTH-0001",
				"userPrincipalName":          "user@example.invalid",
				"osVersion":                  "10.0.22631.1",
				"model":                      "SyntheticBook 14",
				"manufacturer":               "Contoso",
				"wiFiMacAddress":             "001122334455",
				"partnerReportedThreatState": "secured",
				"complianceGracePeriodExpirationDateTime": "2026-07-19T21:04:22Z",
			},
		},
	}

	c := newTestCollector(g)
	c.fleet = collectors.NewCachingFleetFetcher(g, base, 30*time.Minute)

	rec := telemetrytest.New()
	if err := c.Collect(context.Background(), rec.Emitter(), recordoutcome.NewRecorder()); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	osVersionPts := rec.MetricPoints(osVersionCountMetricName)
	if len(osVersionPts) != 1 {
		t.Fatalf("os_version metric points = %+v, want 1", osVersionPts)
	}
	if got := osVersionPts[0].Attrs[semconv.AttrOsVersion]; got != "10.0.22631.1" {
		t.Errorf("os_version.count attr = %q, want %q", got, "10.0.22631.1")
	}

	logs := rec.LogRecords()
	if len(logs) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs))
	}
	wantAttrs := map[string]string{
		semconv.AttrId:                              "00000000-0000-0000-0000-000000000001",
		semconv.AttrDeviceName:                      "WORKSTATION-01",
		semconv.AttrSerialNumber:                    "SN-SYNTH-0001",
		semconv.AttrUserPrincipalName:               "user@example.invalid",
		semconv.AttrComplianceState:                 "compliant",
		semconv.AttrOperatingSystem:                 "Windows",
		semconv.AttrOsVersion:                       "10.0.22631.1",
		semconv.AttrIsEncrypted:                     "true",
		semconv.AttrStalenessBucket:                 "under_1d",
		semconv.AttrLastSyncDateTime:                "2026-07-15T11:30:00Z",
		semconv.AttrModel:                           "SyntheticBook 14",
		semconv.AttrManufacturer:                    "Contoso",
		semconv.AttrWifiMacAddress:                  "001122334455",
		semconv.AttrPartnerReportedThreatState:      "secured",
		semconv.AttrComplianceGracePeriodExpiration: "2026-07-19T21:04:22Z",
	}
	for k, want := range wantAttrs {
		if got := logs[0].Attrs[k]; got != want {
			t.Errorf("log attr %s = %q, want %q", k, got, want)
		}
	}

	// Verify second walk hits the cache without issuing another managedDevices GET.
	rec2 := telemetrytest.New()
	if err := c.Collect(context.Background(), rec2.Emitter(), recordoutcome.NewRecorder()); err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	listCalls := 0
	for _, u := range g.calls {
		if strings.HasPrefix(u, base+"/deviceManagement/managedDevices?") {
			listCalls++
		}
	}
	if listCalls != 1 {
		t.Errorf("managedDevices list calls = %d, want 1 across shared cache hit", listCalls)
	}
}
