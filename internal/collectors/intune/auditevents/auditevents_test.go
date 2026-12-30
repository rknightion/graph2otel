package auditevents

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// recordingFetcher is a logpipeline.PageFetcher that returns a fixed set of
// records once and records every requested page URL, so a test can both drain
// records and assert the exact first-page URL the collector built.
type recordingFetcher struct {
	records  []map[string]any
	seenURLs []string
}

func (f *recordingFetcher) FetchPage(_ context.Context, pageURL string) ([]map[string]any, string, error) {
	f.seenURLs = append(f.seenURLs, pageURL)
	return f.records, "", nil
}

func depsWith(t *testing.T, f *recordingFetcher) collectors.WindowDeps {
	t.Helper()
	return collectors.WindowDeps{
		TenantID: "t1",
		Fetcher:  f,
		Store:    checkpoint.NewStore(t.TempDir()),
	}
}

// Synthetic event in the live-measured wire shape. Both user and application
// fields are populated. The first resource has no modified properties; the
// second has a literal null marker for its name and a composite resource ID.
// Only property names should be emitted, never the old or new values.
const exampleAuditEvent = `{
  "activity": null,
  "activityDateTime": "2025-10-10T12:30:00.1234567Z",
  "activityOperationType": "Create",
  "activityResult": "Success",
  "activityType": "Create DeviceManagementConfigurationPolicyAssignment",
  "actor": {
    "applicationDisplayName": "Example management application",
    "applicationId": "33333333-3333-3333-3333-333333333333",
    "auditActorType": "ItPro",
    "ipAddress": null,
    "servicePrincipalName": null,
    "userId": "44444444-4444-4444-4444-444444444444",
    "userPermissions": [
      "*"
    ],
    "userPrincipalName": "operator@example.com"
  },
  "category": "DeviceConfiguration",
  "componentName": "DeviceConfiguration",
  "correlationId": "22222222-2222-2222-2222-222222222222",
  "displayName": "Update Example application 2.0 (Test)",
  "id": "11111111-1111-1111-1111-111111111111",
  "resources": [
    {
      "auditResourceType": "DeviceManagementConfigurationPolicy",
      "displayName": "Example application",
      "modifiedProperties": [],
      "resourceId": "55555555-5555-5555-5555-555555555555"
    },
    {
      "auditResourceType": "DeviceManagementConfigurationPolicyAssignment",
      "displayName": "<null>",
      "modifiedProperties": [
        {
          "displayName": "Target.Type",
          "newValue": "ExampleAssignmentTarget",
          "oldValue": null
        },
        {
          "displayName": "Target.DeviceAndAppManagementAssignmentFilterId",
          "newValue": "<null>",
          "oldValue": null
        },
        {
          "displayName": "Target.DeviceAndAppManagementAssignmentFilterType",
          "newValue": "None",
          "oldValue": null
        },
        {
          "displayName": "Id",
          "newValue": "55555555-5555-5555-5555-555555555555_66666666-6666-6666-6666-666666666666",
          "oldValue": null
        },
        {
          "displayName": "Source",
          "newValue": "ExampleStatus",
          "oldValue": null
        },
        {
          "displayName": "SourceId",
          "newValue": "55555555-5555-5555-5555-555555555555",
          "oldValue": null
        },
        {
          "displayName": "DeviceManagementAPIVersion",
          "newValue": "2025-10-09",
          "oldValue": null
        }
      ],
      "resourceId": "55555555-5555-5555-5555-555555555555_66666666-6666-6666-6666-666666666666"
    }
  ]
}`

// Decode the fixture into the same shape the fetcher supplies.
func decodeFixture(t *testing.T, raw string) map[string]any {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatalf("decode full record: %v", err)
	}
	return rec
}

// The smaller fixtures below exercise individual branches of the mapper.

// secretOld and secretNew are the stand-in credential values that must never
// reach an OTLP attribute. See TestMapAuditEventNeverEmitsModifiedPropertyValues.
const (
	secretOld = "MIIC-fake-old-certificate-blob-DO-NOT-LEAK"
	secretNew = "MIIC-fake-new-certificate-blob-DO-NOT-LEAK"
)

// Exercise a user actor with an IP address and a service principal name.
func userInitiatedAuditEvent() map[string]any {
	return map[string]any{
		"id":                    "audit-1",
		"activityDateTime":      "2026-07-01T10:00:00Z",
		"activity":              "Create",
		"activityType":          "deviceConfiguration",
		"activityOperationType": "Create",
		"activityResult":        "success",
		"category":              "DeviceConfiguration",
		"componentName":         "DeviceConfiguration",
		"displayName":           "Create deviceConfiguration",
		"correlationId":         "corr-1",
		"actor": map[string]any{
			"auditActorType":    "ItPro",
			"userPrincipalName": "alice@contoso.com",
			"userId":            "user-guid",
			"ipAddress":         "203.0.113.9",
		},
		"resources": []any{
			map[string]any{
				"auditResourceType": "deviceConfiguration",
				"displayName":       "Baseline Config",
				"modifiedProperties": []any{
					map[string]any{"displayName": "displayName", "oldValue": "\"Old Name\"", "newValue": "\"Baseline Config\""},
				},
			},
		},
	}
}

// Exercise the warning severity for a failed operation.
func appInitiatedFailureAuditEvent() map[string]any {
	return map[string]any{
		"id":               "audit-2",
		"activityDateTime": "2026-07-01T11:00:00Z",
		"activity":         "Update",
		"activityResult":   "failure",
		"category":         "DeviceConfiguration",
		"actor": map[string]any{
			"applicationDisplayName": "My Automation App",
			"applicationId":          "app-guid",
		},
	}
}

// Use distinct sentinels to check that old and new property values stay out
// of both the mapped event and the emitted record.
func secretBearingAuditEvent() map[string]any {
	return map[string]any{
		"id":               "audit-3",
		"activityDateTime": "2026-07-01T12:00:00Z",
		"activity":         "Update",
		"activityResult":   "success",
		"category":         "Certificate",
		"resources": []any{
			map[string]any{
				"auditResourceType": "deviceConfiguration",
				"displayName":       "VPN Cert Profile",
				"modifiedProperties": []any{
					map[string]any{
						"displayName": "certificate",
						"oldValue":    secretOld,
						"newValue":    secretNew,
					},
				},
			},
		},
	}
}

// Check the full event, including the exact set of emitted keys.
func TestMapAuditEventAgainstFullRecord(t *testing.T) {
	id, ev := mapAuditEvent(decodeFixture(t, exampleAuditEvent))

	if id != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("dedupe id = %q, want the record's immutable audit id", id)
	}
	if ev.Name != eventName {
		t.Fatalf("event name = %q, want %q", ev.Name, eventName)
	}
	if ev.Severity != telemetry.SeverityInfo {
		t.Errorf("Success activityResult severity = %v, want Info", ev.Severity)
	}

	// The body uses displayName when activity is null.
	wantBody := "DeviceConfiguration: Update Example application 2.0 (Test) (Success)"
	if ev.Body != wantBody {
		t.Errorf("body = %q, want %q", ev.Body, wantBody)
	}

	// Both null actor fields must be absent.
	wantKeys := []string{
		"activity_operation_type",
		"activity_result",
		"activity_type",
		"actor_application_display_name",
		"actor_application_id",
		"actor_type",
		"actor_user_id",
		"actor_user_principal_name",
		"category",
		"component_name",
		"correlation_id",
		"display_name",
		"id",
		"modified_property_names",
		"resource_display_names",
		"resource_types",
	}
	gotKeys := make([]string, 0, len(ev.Attrs))
	for k := range ev.Attrs {
		gotKeys = append(gotKeys, k)
	}
	sort.Strings(gotKeys)
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Errorf("attribute key set mismatch\n got: %v\nwant: %v", gotKeys, wantKeys)
	}

	wantScalars := map[string]any{
		"id":                             "11111111-1111-1111-1111-111111111111",
		"activity_type":                  "Create DeviceManagementConfigurationPolicyAssignment",
		"activity_operation_type":        "Create",
		"activity_result":                "Success",
		"category":                       "DeviceConfiguration",
		"component_name":                 "DeviceConfiguration",
		"display_name":                   "Update Example application 2.0 (Test)",
		"correlation_id":                 "22222222-2222-2222-2222-222222222222",
		"actor_type":                     "ItPro",
		"actor_user_principal_name":      "operator@example.com",
		"actor_user_id":                  "44444444-4444-4444-4444-444444444444",
		"actor_application_display_name": "Example management application",
		"actor_application_id":           "33333333-3333-3333-3333-333333333333",
	}
	for k, want := range wantScalars {
		if got := ev.Attrs[k]; got != want {
			t.Errorf("attr %q = %v, want %v", k, got, want)
		}
	}

	// Slice attributes: both resources contribute their type; the literal
	// "<null>" resource displayName is emitted verbatim; only the SECOND
	// resource has modifiedProperties (the first's array is empty).
	wantSlices := map[string][]string{
		"resource_types": {
			"DeviceManagementConfigurationPolicy",
			"DeviceManagementConfigurationPolicyAssignment",
		},
		"resource_display_names": {"Example application", "<null>"},
		"modified_property_names": {
			"Target.Type",
			"Target.DeviceAndAppManagementAssignmentFilterId",
			"Target.DeviceAndAppManagementAssignmentFilterType",
			"Id",
			"Source",
			"SourceId",
			"DeviceManagementAPIVersion",
		},
	}
	for k, want := range wantSlices {
		got, ok := ev.Attrs[k].([]string)
		if !ok {
			t.Errorf("attr %q = %#v, want []string", k, ev.Attrs[k])
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("attr %q = %v, want %v", k, got, want)
		}
	}

	// Check distinct property values. The literal null marker is also a resource
	// name, so its presence alone would not indicate a property value.
	forbiddenValues := []string{
		"ExampleAssignmentTarget",
		"ExampleStatus",
		"2025-10-09",
		"55555555-5555-5555-5555-555555555555_66666666-6666-6666-6666-666666666666",
	}
	for k, v := range ev.Attrs {
		rendered := fmt.Sprintf("%v", v)
		for _, forbidden := range forbiddenValues {
			if strings.Contains(rendered, forbidden) {
				t.Errorf("attr %q = %v leaked a modifiedProperties value %q", k, v, forbidden)
			}
		}
	}
}

// Exercise the optional actor fields absent from the full fixture.
func TestMapAuditEventUserInitiatedSuccess(t *testing.T) {
	rec := userInitiatedAuditEvent()

	id, ev := mapAuditEvent(rec)
	if id != "audit-1" {
		t.Fatalf("dedupe id = %q, want audit-1", id)
	}
	if ev.Name != eventName {
		t.Fatalf("event name = %q, want %q", ev.Name, eventName)
	}
	if ev.Severity != telemetry.SeverityInfo {
		t.Errorf("successful audit severity = %v, want Info", ev.Severity)
	}
	wantBody := "DeviceConfiguration: Create deviceConfiguration (success)"
	if ev.Body != wantBody {
		t.Errorf("body = %q, want %q", ev.Body, wantBody)
	}

	wantAttrs := map[string]any{
		"id":                        "audit-1",
		"activity":                  "Create",
		"activity_type":             "deviceConfiguration",
		"activity_operation_type":   "Create",
		"activity_result":           "success",
		"category":                  "DeviceConfiguration",
		"component_name":            "DeviceConfiguration",
		"display_name":              "Create deviceConfiguration",
		"correlation_id":            "corr-1",
		"actor_type":                "ItPro",
		"actor_user_principal_name": "alice@contoso.com",
		"actor_user_id":             "user-guid",
		"actor_ip_address":          "203.0.113.9",
	}
	for k, want := range wantAttrs {
		if got := ev.Attrs[k]; got != want {
			t.Errorf("attr %q = %v, want %v", k, got, want)
		}
	}

	resourceTypes, ok := ev.Attrs["resource_types"].([]string)
	if !ok || len(resourceTypes) != 1 || resourceTypes[0] != "deviceConfiguration" {
		t.Errorf("resource_types = %v, want [deviceConfiguration]", ev.Attrs["resource_types"])
	}
	resourceNames, ok := ev.Attrs["resource_display_names"].([]string)
	if !ok || len(resourceNames) != 1 || resourceNames[0] != "Baseline Config" {
		t.Errorf("resource_display_names = %v, want [Baseline Config]", ev.Attrs["resource_display_names"])
	}
	modifiedNames, ok := ev.Attrs["modified_property_names"].([]string)
	if !ok || len(modifiedNames) != 1 || modifiedNames[0] != "displayName" {
		t.Errorf("modified_property_names = %v, want [displayName]", ev.Attrs["modified_property_names"])
	}
}

func TestMapAuditEventFailureIsWarn(t *testing.T) {
	rec := appInitiatedFailureAuditEvent()

	_, ev := mapAuditEvent(rec)
	if ev.Severity != telemetry.SeverityWarn {
		t.Errorf("failed audit severity = %v, want Warn", ev.Severity)
	}
	if ev.Attrs["actor_application_display_name"] != "My Automation App" {
		t.Errorf("actor_application_display_name = %v, want My Automation App", ev.Attrs["actor_application_display_name"])
	}
	if ev.Attrs["actor_application_id"] != "app-guid" {
		t.Errorf("actor_application_id = %v, want app-guid", ev.Attrs["actor_application_id"])
	}
	if _, present := ev.Attrs["actor_user_principal_name"]; present {
		t.Errorf("app-initiated audit must not carry actor_user_principal_name, attrs=%v", ev.Attrs)
	}
	if _, present := ev.Attrs["resource_types"]; present {
		t.Errorf("record with no resources must not carry resource_types, attrs=%v", ev.Attrs)
	}
}

// TestMapAuditEventNeverEmitsModifiedPropertyValues is the required PII/secret
// redaction guard: a modifiedProperties entry can carry a certificate or
// credential string in oldValue/newValue (or a UPN/IP in other audited
// fields). mapAuditEvent must emit only the changed property's NAME, never
// its value, so a secret that changed hands never reaches an OTLP attribute.
func TestMapAuditEventNeverEmitsModifiedPropertyValues(t *testing.T) {
	rec := secretBearingAuditEvent()

	_, ev := mapAuditEvent(rec)

	// Scan every attribute's rendered form (covers string, []string, int,
	// etc.) for the secret values — they must never appear anywhere in the
	// emitted Event.
	for k, v := range ev.Attrs {
		rendered := fmt.Sprintf("%v", v)
		if strings.Contains(rendered, secretOld) || strings.Contains(rendered, secretNew) {
			t.Fatalf("attr %q = %v leaked a modifiedProperties value", k, v)
		}
	}
	if strings.Contains(ev.Body, secretOld) || strings.Contains(ev.Body, secretNew) {
		t.Fatalf("Body %q leaked a modifiedProperties value", ev.Body)
	}

	// The property NAME is expected to survive — only the value is redacted.
	names, ok := ev.Attrs["modified_property_names"].([]string)
	if !ok || len(names) != 1 || names[0] != "certificate" {
		t.Errorf("modified_property_names = %v, want [certificate]", ev.Attrs["modified_property_names"])
	}
}

// Exercise the full fixture and the property-value sentinels through the
// collector, including slice serialisation and severity mapping.
func TestCollectorEmitsFullRecordsEndToEnd(t *testing.T) {
	f := &recordingFetcher{records: []map[string]any{
		decodeFixture(t, exampleAuditEvent),
		secretBearingAuditEvent(),
	}}
	// Cover the remaining result variants.
	results := []struct {
		id, result, severity string
	}{
		{"title-case-result", "Failure", "WARN"},
		{"lower-case-result", "failure", "WARN"},
		{"successful-result", "Success", "INFO"},
		{"empty-result", "", "INFO"},
	}
	for _, tc := range results {
		f.records = append(f.records, map[string]any{
			"id": tc.id, "activityDateTime": "2026-07-01T09:10:00Z", "activityResult": tc.result,
		})
	}
	rec := telemetrytest.New()
	c := newCollector(collectors.WindowDeps{TenantID: "t1", Fetcher: f, Store: checkpoint.NewStore(t.TempDir())})

	// Use a fixed window containing all the fixture timestamps.
	from := time.Date(2025, 9, 1, 0, 0, 0, 0, time.UTC)
	if _, err := c.CollectWindow(context.Background(), from, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), rec.Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow: %v", err)
	}

	logs := rec.LogRecords()
	if want := 2 + len(results); len(logs) != want {
		t.Fatalf("emitted %d records, want %d", len(logs), want)
	}
	for _, got := range logs {
		if got.EventName != eventName {
			t.Errorf("event name = %q, want %q", got.EventName, eventName)
		}
	}
	for _, tc := range results {
		i := slices.IndexFunc(logs, func(log telemetrytest.LogRecord) bool { return log.Attrs["id"] == tc.id })
		if i < 0 {
			t.Errorf("no log for %s", tc.id)
			continue
		}
		got := logs[i]
		if got.SeverityText != tc.severity {
			t.Errorf("activityResult %q severity = %s, want %s", tc.result, got.SeverityText, tc.severity)
		}
		if result, present := got.Attrs["activity_result"]; result != tc.result || present != (tc.result != "") {
			t.Errorf("activityResult %q emitted activity_result = %q (present: %t)", tc.result, result, present)
		}
	}

	// No distinct modified property value may reach an attribute or the body.
	forbidden := []string{
		secretOld, secretNew,
		"ExampleAssignmentTarget", "ExampleStatus", "2025-10-09",
		"55555555-5555-5555-5555-555555555555_66666666-6666-6666-6666-666666666666",
	}
	for _, got := range logs {
		for k, v := range got.Attrs {
			for _, bad := range forbidden {
				if strings.Contains(v, bad) {
					t.Fatalf("emitted attr %q = %q leaked a modifiedProperties value %q", k, v, bad)
				}
			}
		}
		for _, bad := range forbidden {
			if strings.Contains(got.Body, bad) {
				t.Fatalf("emitted body %q leaked a modifiedProperties value %q", got.Body, bad)
			}
		}
	}

	byID := map[string]map[string]string{}
	for _, got := range logs {
		byID[got.Attrs["id"]] = got.Attrs
	}

	// The property NAME survives to the emitter — only the value is excluded.
	if got := byID["audit-3"]["modified_property_names"]; got != "certificate" {
		t.Errorf("audit-3 modified_property_names = %q, want %q", got, "certificate")
	}

	// Check the full record after emission, including the serialised slices.
	full := byID["11111111-1111-1111-1111-111111111111"]
	wantFull := map[string]string{
		"id":                             "11111111-1111-1111-1111-111111111111",
		"activity_type":                  "Create DeviceManagementConfigurationPolicyAssignment",
		"activity_operation_type":        "Create",
		"activity_result":                "Success",
		"category":                       "DeviceConfiguration",
		"component_name":                 "DeviceConfiguration",
		"display_name":                   "Update Example application 2.0 (Test)",
		"correlation_id":                 "22222222-2222-2222-2222-222222222222",
		"actor_type":                     "ItPro",
		"actor_user_principal_name":      "operator@example.com",
		"actor_user_id":                  "44444444-4444-4444-4444-444444444444",
		"actor_application_display_name": "Example management application",
		"actor_application_id":           "33333333-3333-3333-3333-333333333333",
		"resource_types":                 "DeviceManagementConfigurationPolicy,DeviceManagementConfigurationPolicyAssignment",
		"resource_display_names":         "Example application,<null>",
		"modified_property_names":        "Target.Type,Target.DeviceAndAppManagementAssignmentFilterId,Target.DeviceAndAppManagementAssignmentFilterType,Id,Source,SourceId,DeviceManagementAPIVersion",
	}
	for k, want := range wantFull {
		if got := full[k]; got != want {
			t.Errorf("full record emitted attr %q = %q, want %q", k, got, want)
		}
	}

	// Null actor fields must be absent or empty.
	for _, k := range []string{"actor_ip_address", "activity"} {
		if v, present := full[k]; present && v != "" {
			t.Errorf("full record emitted %q = %q, want it absent (null on the wire)", k, v)
		}
	}

	// The transport stamp the engine applies at the emitter boundary (#141).
	if got := full["ingest_transport"]; got != "graph" {
		t.Errorf("ingest_transport = %q, want graph", got)
	}
}

func TestNotExperimentalNoLicenseGate(t *testing.T) {
	f := &recordingFetcher{records: []map[string]any{{"id": "a", "activityDateTime": "2026-07-01T10:00:00Z"}}}
	c := newCollector(depsWith(t, f))

	if _, ok := any(c).(collectors.Experimental); ok {
		t.Error("audit-events collector must not implement Experimental (v1.0, not beta)")
	}
	perms := c.RequiredPermissions()
	if len(perms) != 1 || perms[0] != "DeviceManagementApps.Read.All" {
		t.Errorf("RequiredPermissions = %v, want [DeviceManagementApps.Read.All]", perms)
	}
}

func TestFirstPageURLIsV1AndUsesActivityDateTimeNoOrderBy(t *testing.T) {
	f := &recordingFetcher{records: []map[string]any{{"id": "a", "activityDateTime": "2026-07-01T10:00:00Z"}}}
	c := newCollector(depsWith(t, f))

	from := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)
	if _, err := c.CollectWindow(context.Background(), from, from.Add(time.Hour), telemetrytest.New().Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow: %v", err)
	}
	if len(f.seenURLs) == 0 {
		t.Fatal("no page fetched")
	}
	u := f.seenURLs[0]
	if !strings.HasPrefix(u, "https://graph.microsoft.com/v1.0/deviceManagement/auditEvents?") {
		t.Errorf("first-page URL = %q, want the v1.0 auditEvents endpoint", u)
	}
	if !strings.Contains(u, "activityDateTime") {
		t.Errorf("first-page URL = %q, want an activityDateTime filter", u)
	}
	if strings.Contains(u, "%24orderby") || strings.Contains(u, "$orderby") {
		t.Errorf("first-page URL = %q, must NOT $orderby (server order is unreliable on this endpoint)", u)
	}
}

// TestCollectorSortsOutOfOrderArrivalsClientSide proves OrderByReliable=false
// is honored: records are returned out of activityDateTime order by the
// fetcher (as if the server's own ordering were unreliable), and the
// watermark still advances to the truly-newest record's time minus the
// safety lag, not to whichever record happened to arrive last.
func TestCollectorSortsOutOfOrderArrivalsClientSide(t *testing.T) {
	dir := t.TempDir()
	from := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)
	newest := "2026-07-01T09:45:00Z"

	// Deliberately out of chronological order.
	f := &recordingFetcher{records: []map[string]any{
		{"id": "b", "activityDateTime": newest, "activityResult": "success", "category": "DeviceConfiguration"},
		{"id": "a", "activityDateTime": "2026-07-01T09:10:00Z", "activityResult": "success", "category": "DeviceConfiguration"},
	}}
	store := checkpoint.NewStore(dir)
	rec := telemetrytest.New()
	c := newCollector(collectors.WindowDeps{TenantID: "t1", Fetcher: f, Store: store})

	if _, err := c.CollectWindow(context.Background(), from, from.Add(time.Hour), rec.Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow: %v", err)
	}
	if got := len(rec.LogRecords()); got != 2 {
		t.Fatalf("emitted %d records, want 2", got)
	}

	cp, err := store.Load("t1", path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cp.Watermark.IsZero() {
		t.Fatal("watermark was not persisted")
	}
	wantHW := time.Date(2026, 7, 1, 9, 45, 0, 0, time.UTC).Add(-logpipelineDefaultSafetyLag)
	if !cp.Watermark.Equal(wantHW) {
		t.Errorf("watermark = %v, want newest(%s) - safetyLag = %v", cp.Watermark, newest, wantHW)
	}
}

// TestCollectorDedupesByID drives two overlapping polls sharing one repeated
// id and asserts the repeated record emits only once, guarding the
// overlap-window dedupe model the issue's acceptance criteria calls for.
func TestCollectorDedupesByID(t *testing.T) {
	dir := t.TempDir()
	from := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)

	store := checkpoint.NewStore(dir)
	rec := telemetrytest.New()
	f := &recordingFetcher{records: []map[string]any{
		{"id": "dup-1", "activityDateTime": "2026-07-01T09:10:00Z", "activityResult": "success", "category": "DeviceConfiguration"},
	}}
	c := newCollector(collectors.WindowDeps{TenantID: "t1", Fetcher: f, Store: store})

	if _, err := c.CollectWindow(context.Background(), from, from.Add(time.Hour), rec.Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow (first poll): %v", err)
	}
	// Second, overlapping poll returns the SAME record again.
	if _, err := c.CollectWindow(context.Background(), from, from.Add(2*time.Hour), rec.Emitter(), nil); err != nil {
		t.Fatalf("CollectWindow (second poll): %v", err)
	}

	if got := len(rec.LogRecords()); got != 1 {
		t.Fatalf("emitted %d records across two overlapping polls, want 1 (deduped by id)", got)
	}
}

// logpipelineDefaultSafetyLag mirrors logpipeline.DefaultSafetyLag (15m), the
// margin the engine trails the watermark by when EndpointConfig.SafetyLag is
// left at its default.
const logpipelineDefaultSafetyLag = 15 * time.Minute
