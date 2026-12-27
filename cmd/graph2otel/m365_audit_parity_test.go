package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/jobpipeline"
	"github.com/rknightion/graph2otel/internal/o365activityclient"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

type parityFakeJobClient struct {
	records []map[string]any
	served  bool
}

func (f *parityFakeJobClient) CreateQuery(context.Context, string, []byte) (string, string, error) {
	return "parity-query-1", jobpipeline.StatusNotStarted, nil
}

func (f *parityFakeJobClient) QueryStatus(context.Context, string) (string, error) {
	return jobpipeline.StatusSucceeded, nil
}

func (f *parityFakeJobClient) FetchRecordsPage(context.Context, string) ([]map[string]any, string, error) {
	if f.served {
		return nil, "", nil
	}
	f.served = true
	return f.records, "", nil
}

func newM365ActivityForParity(t *testing.T, srvURL string, contentTypes ...o365activityclient.ContentType) collector.WindowCollector {
	t.Helper()
	const tenantID = "00000000-0000-4000-8000-000000000001"
	client, err := o365activityclient.NewClient(
		startupTenantAuth(tenantID),
		o365activityclient.Options{BaseURL: srvURL},
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	deps := collectors.O365Deps{
		Client:       client,
		TenantID:     tenantID,
		Store:        checkpoint.NewStore(t.TempDir()),
		ContentTypes: contentTypes,
	}
	for _, f := range collectors.O365All() {
		rw := f(deps)
		if rw.Collector != nil && rw.Collector.Name() == "m365.activity" {
			return rw.Collector
		}
	}
	t.Fatal("m365.activity not registered in collectors.O365All()")
	return nil
}

func newM365UnifiedAuditForParity(t *testing.T, client jobpipeline.JobClient) collector.WindowCollector {
	t.Helper()
	const tenantID = "00000000-0000-4000-8000-000000000001"
	deps := collectors.WindowDeps{
		TenantID:  tenantID,
		JobClient: client,
		Store:     checkpoint.NewStore(t.TempDir()),
		Logger:    slog.New(slog.DiscardHandler),
	}
	for _, f := range collectors.WindowAll() {
		rw := f(deps)
		if rw.Collector != nil && rw.Collector.Name() == "m365.unified_audit" {
			return rw.Collector
		}
	}
	t.Fatal("m365.unified_audit not registered in collectors.WindowAll()")
	return nil
}

// TestM365AuditCrossTransportParity drives the same classic audit payloads
// directly through m365.activity and nested under auditData through
// m365.unified_audit, asserting identical m365.audit output across transports
// apart from ingest_transport, record_type_id, and user_type_id.
func TestM365AuditCrossTransportParity(t *testing.T) {
	const (
		tenantID     = "00000000-0000-4000-8000-000000000001"
		orgID        = "00000000-0000-4000-8000-000000000010"
		secretOldVal = "SENTINEL-OLD-SECRET-MUST-NOT-LEAK"
		secretNewVal = "SENTINEL-NEW-SECRET-MUST-NOT-LEAK"
		classicJSON  = `[
			{
				"Id": "parity-classic-1",
				"CreationTime": "2026-07-16T09:15:00",
				"RecordType": 8,
				"UserType": 4,
				"Operation": "Update application",
				"Workload": "AzureActiveDirectory",
				"OrganizationId": "00000000-0000-4000-8000-000000000010",
				"Version": 1,
				"AzureActiveDirectoryEventType": 1,
				"ResultStatus": "Failed",
				"UserKey": "user-key-parity-1",
				"UserId": "Not Available",
				"ClientIP": "198.51.100.10",
				"ObjectId": "obj-parity-1",
				"ModifiedProperties": [
					{"Name": "KeyDescription", "OldValue": "SENTINEL-OLD-SECRET-MUST-NOT-LEAK", "NewValue": "SENTINEL-NEW-SECRET-MUST-NOT-LEAK"}
				],
				"ExtendedProperties": [
					{"Name": "UserAgent", "Value": "Go-http-client/2.0"},
					{"Name": "EmptyDetail", "Value": ""},
					{"Name": "RequestType", "Value": "OAuth2:Token"}
				],
				"Actor": [
					{"ID": "actor-parity-1", "Type": 5}
				]
			},
			{
				"Id": "parity-teams-1",
				"CreationTime": "2026-07-16T09:20:00",
				"RecordType": 25,
				"UserType": 0,
				"Operation": "MeetingParticipantDetail",
				"Workload": "MicrosoftTeams",
				"OrganizationId": "00000000-0000-4000-8000-000000000010",
				"Version": 1,
				"ResultStatus": "Success",
				"UserKey": "user-key-teams-1",
				"UserId": "alice@example.com",
				"TeamGuid": "team-guid-1",
				"TeamName": "Example Team",
				"ChannelGuid": "channel-guid-1",
				"ChannelName": "General",
				"Members": [
					{"DisplayName": "Alice", "OrganizationId": "org-1", "Role": 2, "UPN": "alice@example.com"}
				],
				"CommunicationType": "Meeting",
				"CommunicationSubType": "AdHocMeeting",
				"Modalities": "Audio",
				"ProviderTypes": "Teams",
				"MeetingDetailId": "meeting-detail-1",
				"CallId": "call-1",
				"JoinTime": "2026-07-16T09:18:00",
				"LeaveTime": "2026-07-16T09:19:30",
				"StartTime": "2026-07-16T09:17:00",
				"EndTime": "2026-07-16T09:20:00",
				"IsJoinedFromLobby": false,
				"MeetingURL": "teams.microsoft.com/l/meetup-join/example",
				"Organizer": {"UserObjectId": "org-user-1", "OrganizationId": "org-1"},
				"Attendees": [
					{"DisplayName": "Alice", "OrganizationId": "org-1", "RecipientType": "InternalFederated", "UserObjectId": "att-1", "Role": 1, "UPN": "alice@example.com"}
				],
				"ExtraProperties": [
					{"Key": "UserAgent", "Value": "TeamsClient/1.0"},
					{"Key": "UsersInvitedDuringMeeting", "Value": "True"},
					{"Key": "RTMPInEnabled", "Value": "False"}
				],
				"AddOnGuid": "tab::addon-1",
				"AddOnType": 3,
				"AddOnName": "Notes",
				"TabType": "extension",
				"ParticipantInfo": {
					"HasForeignTenantUsers": true,
					"HasGuestUsers": false,
					"HasOtherGuestUsers": false,
					"HasUnauthenticatedUsers": false,
					"ParticipatingTenantIds": ["tenant-2"]
				},
				"DeviceId": "device-1",
				"DeviceInformation": "Mac"
			},
			{
				"Id": "parity-quarantine-1",
				"CreationTime": "2026-07-16T09:25:00",
				"RecordType": 65,
				"UserType": 4,
				"Operation": "QuarantineReleaseMessage",
				"Workload": "Quarantine",
				"OrganizationId": "00000000-0000-4000-8000-000000000010",
				"Version": 1,
				"ResultStatus": "Successful",
				"UserKey": "Quarantine",
				"UserId": "System release",
				"NetworkMessageId": "msg-parity-1",
				"ReleaseTo": "bob@example.com",
				"RequestType": 2
			}
		]`
	)

	var classicRecords []map[string]any
	if err := json.Unmarshal([]byte(classicJSON), &classicRecords); err != nil {
		t.Fatalf("unmarshal classic records: %v", err)
	}

	recordTypeNames := map[float64]string{
		8:  "AzureActiveDirectory",
		25: "MicrosoftTeams",
		65: "Quarantine",
	}
	userTypeNames := map[float64]string{
		0: "Regular",
		4: "System",
	}

	unifiedRecords := make([]map[string]any, 0, len(classicRecords))
	for _, c := range classicRecords {
		rt, _ := c["RecordType"].(float64)
		ut, _ := c["UserType"].(float64)
		created, _ := c["CreationTime"].(string)
		env := map[string]any{
			"id":                 c["Id"],
			"createdDateTime":    created + "Z",
			"auditLogRecordType": recordTypeNames[rt],
			"operation":          c["Operation"],
			"organizationId":     orgID,
			"service":            c["Workload"],
			"userType":           userTypeNames[ut],
			"userId":             c["UserKey"],
			"userPrincipalName":  c["UserId"],
			"objectId":           c["ObjectId"],
			"clientIp":           nil,
			"auditData":          c,
		}
		unifiedRecords = append(unifiedRecords, env)
	}

	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const feed = "/api/v1.0/" + tenantID + "/activity/feed"
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == feed+"/subscriptions/start" && r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"contentType":"Audit.General","status":"enabled"}`)
		case r.URL.Path == feed+"/subscriptions/content" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]map[string]string{{
				"contentType":       "Audit.General",
				"contentId":         "blob-parity",
				"contentUri":        "http://" + r.Host + feed + "/audit/blob-parity",
				"contentCreated":    now.Add(-time.Hour).Format(time.RFC3339),
				"contentExpiration": now.Add(time.Hour).Format(time.RFC3339),
			}})
		case r.URL.Path == feed+"/audit/blob-parity" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, classicJSON)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	actCol := newM365ActivityForParity(t, srv.URL, o365activityclient.ContentGeneral)
	actRec := telemetrytest.New()
	if _, err := actCol.CollectWindow(t.Context(), now.Add(-2*time.Hour), now.Add(-30*time.Minute), actRec.Emitter(), nil); err != nil {
		t.Fatalf("activity CollectWindow: %v", err)
	}

	uniCol := newM365UnifiedAuditForParity(t, &parityFakeJobClient{records: unifiedRecords})
	uniRec := telemetrytest.New()
	uniFrom := time.Date(2026, 7, 16, 9, 0, 0, 0, time.UTC)
	uniTo := time.Date(2026, 7, 16, 10, 0, 0, 0, time.UTC)
	if _, err := uniCol.CollectWindow(t.Context(), uniFrom, uniTo, uniRec.Emitter(), nil); err != nil {
		t.Fatalf("unifiedaudit CollectWindow: %v", err)
	}

	actLogs := actRec.LogRecords()
	uniLogs := uniRec.LogRecords()
	if len(actLogs) != len(classicRecords) {
		t.Fatalf("activity emitted %d logs, want %d", len(actLogs), len(classicRecords))
	}
	if len(uniLogs) != len(classicRecords) {
		t.Fatalf("unifiedaudit emitted %d logs, want %d", len(uniLogs), len(classicRecords))
	}

	actByID := map[string]telemetrytest.LogRecord{}
	for _, l := range actLogs {
		actByID[l.Attrs["id"]] = l
	}
	uniByID := map[string]telemetrytest.LogRecord{}
	for _, l := range uniLogs {
		uniByID[l.Attrs["id"]] = l
	}

	for _, id := range []string{"parity-classic-1", "parity-teams-1", "parity-quarantine-1"} {
		al, ok := actByID[id]
		if !ok {
			t.Fatalf("missing activity log for %s", id)
		}
		ul, ok := uniByID[id]
		if !ok {
			t.Fatalf("missing unifiedaudit log for %s", id)
		}

		if al.EventName != "m365.audit" || ul.EventName != "m365.audit" {
			t.Errorf("%s: event names = (%q, %q), want both m365.audit", id, al.EventName, ul.EventName)
		}
		if al.Body != ul.Body {
			t.Errorf("%s: body mismatch: activity=%q unifiedaudit=%q", id, al.Body, ul.Body)
		}
		if al.SeverityNumber != ul.SeverityNumber || al.SeverityText != ul.SeverityText {
			t.Errorf("%s: severity mismatch: activity=(%v,%q) unifiedaudit=(%v,%q)",
				id, al.SeverityNumber, al.SeverityText, ul.SeverityNumber, ul.SeverityText)
		}
		if !al.Timestamp.Equal(ul.Timestamp) {
			t.Errorf("%s: timestamp mismatch: activity=%s unifiedaudit=%s", id, al.Timestamp, ul.Timestamp)
		}

		if al.Attrs["ingest_transport"] != "o365_activity" {
			t.Errorf("%s: activity ingest_transport = %q, want o365_activity", id, al.Attrs["ingest_transport"])
		}
		if ul.Attrs["ingest_transport"] != "audit_query" {
			t.Errorf("%s: unifiedaudit ingest_transport = %q, want audit_query", id, ul.Attrs["ingest_transport"])
		}
		if al.Attrs["record_type_id"] == "" || al.Attrs["user_type_id"] == "" {
			t.Errorf("%s: activity missing record_type_id or user_type_id", id)
		}
		if _, present := ul.Attrs["record_type_id"]; present {
			t.Errorf("%s: unifiedaudit unexpectedly emitted record_type_id", id)
		}
		if _, present := ul.Attrs["user_type_id"]; present {
			t.Errorf("%s: unifiedaudit unexpectedly emitted user_type_id", id)
		}

		aNorm := maps.Clone(al.Attrs)
		delete(aNorm, "ingest_transport")
		delete(aNorm, "record_type_id")
		delete(aNorm, "user_type_id")

		uNorm := maps.Clone(ul.Attrs)
		delete(uNorm, "ingest_transport")

		if !maps.Equal(aNorm, uNorm) {
			var onlyA, onlyU, diff []string
			for k, av := range aNorm {
				uv, ok := uNorm[k]
				if !ok {
					onlyA = append(onlyA, k+"="+av)
				} else if av != uv {
					diff = append(diff, k+": activity="+av+" unifiedaudit="+uv)
				}
			}
			for k, uv := range uNorm {
				if _, ok := aNorm[k]; !ok {
					onlyU = append(onlyU, k+"="+uv)
				}
			}
			slices.Sort(onlyA)
			slices.Sort(onlyU)
			slices.Sort(diff)
			t.Errorf("%s: attribute drift between transports:\n  activity-only: %v\n  unifiedaudit-only: %v\n  value-diff: %v",
				id, onlyA, onlyU, diff)
		}

		for _, banned := range []string{secretOldVal, secretNewVal} {
			if strings.Contains(al.Body, banned) || strings.Contains(ul.Body, banned) {
				t.Errorf("%s: body leaked ModifiedProperties secret", id)
			}
			for k, v := range al.Attrs {
				if strings.Contains(v, banned) {
					t.Errorf("%s: activity attr %s leaked ModifiedProperties secret", id, k)
				}
			}
			for k, v := range ul.Attrs {
				if strings.Contains(v, banned) {
					t.Errorf("%s: unifiedaudit attr %s leaked ModifiedProperties secret", id, k)
				}
			}
		}
	}

	// Pin key fields across all three cases so a double omission cannot pass.
	if got := actByID["parity-classic-1"].Attrs["modified_property_names"]; got == "" {
		t.Errorf("parity-classic-1: modified_property_names missing")
	}
	if got := actByID["parity-classic-1"].Attrs["extended_property_names"]; got != `["UserAgent","EmptyDetail","RequestType"]` {
		t.Errorf("parity-classic-1 (activity): extended_property_names = %q, want %q", got, `["UserAgent","EmptyDetail","RequestType"]`)
	}
	if got := actByID["parity-classic-1"].Attrs["extended_property_values"]; got != `["Go-http-client/2.0","","OAuth2:Token"]` {
		t.Errorf("parity-classic-1 (activity): extended_property_values = %q, want %q", got, `["Go-http-client/2.0","","OAuth2:Token"]`)
	}
	if got := uniByID["parity-classic-1"].Attrs["extended_property_names"]; got != `["UserAgent","EmptyDetail","RequestType"]` {
		t.Errorf("parity-classic-1 (unifiedaudit): extended_property_names = %q, want %q", got, `["UserAgent","EmptyDetail","RequestType"]`)
	}
	if got := uniByID["parity-classic-1"].Attrs["extended_property_values"]; got != `["Go-http-client/2.0","","OAuth2:Token"]` {
		t.Errorf("parity-classic-1 (unifiedaudit): extended_property_values = %q, want %q", got, `["Go-http-client/2.0","","OAuth2:Token"]`)
	}
	if got := actByID["parity-teams-1"].Attrs["team_guid"]; got != "team-guid-1" {
		t.Errorf("parity-teams-1: team_guid = %q, want team-guid-1", got)
	}
	if got := actByID["parity-quarantine-1"].Attrs["network_message_id"]; got != "msg-parity-1" {
		t.Errorf("parity-quarantine-1: network_message_id = %q, want msg-parity-1", got)
	}
	if got := uniByID["parity-quarantine-1"].Attrs["network_message_id"]; got != "msg-parity-1" {
		t.Errorf("parity-quarantine-1 (unifiedaudit): network_message_id = %q, want msg-parity-1", got)
	}
}

// TestM365AuditExtendedPropertiesExportAlignment verifies that exported
// extended_property_names and extended_property_values stay unambiguously
// pairable across both transports when values/names contain commas or quotes,
// when a single entry has an empty value, and when the log attribute budget
// clips an oversized record (#1197).
func TestM365AuditExtendedPropertiesExportAlignment(t *testing.T) {
	const (
		tenantID = "00000000-0000-4000-8000-000000000001"
		orgID    = "00000000-0000-4000-8000-000000000010"
	)

	decodePairs := func(t *testing.T, label string, attrs map[string]string) ([]string, []string) {
		t.Helper()
		rawNames, hasNames := attrs[semconv.AttrExtendedPropertyNames]
		rawValues, hasValues := attrs[semconv.AttrExtendedPropertyValues]
		if !hasNames || !hasValues {
			t.Fatalf("%s: expected both extended property attributes, got hasNames=%v hasValues=%v",
				label, hasNames, hasValues)
		}
		var names, values []string
		if err := json.Unmarshal([]byte(rawNames), &names); err != nil {
			t.Fatalf("%s: extended_property_names = %q is not a valid JSON string array: %v",
				label, rawNames, err)
		}
		if err := json.Unmarshal([]byte(rawValues), &values); err != nil {
			t.Fatalf("%s: extended_property_values = %q is not a valid JSON string array: %v",
				label, rawValues, err)
		}
		if len(names) != len(values) {
			t.Fatalf("%s: extended_property_names (%d: %q) and extended_property_values (%d: %q) length mismatch",
				label, len(names), names, len(values), values)
		}
		return names, values
	}

	collectBoth := func(t *testing.T, classicRecords []map[string]any, budget int) (map[string]telemetrytest.LogRecord, map[string]telemetrytest.LogRecord) {
		t.Helper()
		classicPayload, err := json.Marshal(classicRecords)
		if err != nil {
			t.Fatalf("marshal classic records: %v", err)
		}

		unifiedRecords := make([]map[string]any, 0, len(classicRecords))
		for _, c := range classicRecords {
			created, _ := c["CreationTime"].(string)
			unifiedRecords = append(unifiedRecords, map[string]any{
				"id":                 c["Id"],
				"createdDateTime":    created + "Z",
				"auditLogRecordType": "AzureActiveDirectory",
				"operation":          c["Operation"],
				"organizationId":     orgID,
				"service":            c["Workload"],
				"userType":           "Regular",
				"userId":             c["UserKey"],
				"userPrincipalName":  c["UserId"],
				"objectId":           c["ObjectId"],
				"clientIp":           nil,
				"auditData":          c,
			})
		}

		now := time.Now().UTC().Truncate(time.Second)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const feed = "/api/v1.0/" + tenantID + "/activity/feed"
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == feed+"/subscriptions/start" && r.Method == http.MethodPost:
				_, _ = io.WriteString(w, `{"contentType":"Audit.General","status":"enabled"}`)
			case r.URL.Path == feed+"/subscriptions/content" && r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode([]map[string]string{{
					"contentType":       "Audit.General",
					"contentId":         "blob-extprops",
					"contentUri":        "http://" + r.Host + feed + "/audit/blob-extprops",
					"contentCreated":    now.Add(-time.Hour).Format(time.RFC3339),
					"contentExpiration": now.Add(time.Hour).Format(time.RFC3339),
				}})
			case r.URL.Path == feed+"/audit/blob-extprops" && r.Method == http.MethodGet:
				_, _ = w.Write(classicPayload)
			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		actCol := newM365ActivityForParity(t, srv.URL, o365activityclient.ContentGeneral)
		actRec := telemetrytest.New()
		actEmitter := actRec.Emitter()
		if budget > 0 {
			actEmitter = telemetry.WithAttributeBudget(actEmitter, budget, "m365.activity", tenantID, telemetry.TransportO365Activity)
		}
		if _, err := actCol.CollectWindow(t.Context(), now.Add(-2*time.Hour), now.Add(-30*time.Minute), actEmitter, nil); err != nil {
			t.Fatalf("activity CollectWindow: %v", err)
		}

		uniCol := newM365UnifiedAuditForParity(t, &parityFakeJobClient{records: unifiedRecords})
		uniRec := telemetrytest.New()
		uniEmitter := uniRec.Emitter()
		if budget > 0 {
			uniEmitter = telemetry.WithAttributeBudget(uniEmitter, budget, "m365.unified_audit", tenantID, telemetry.TransportAuditQuery)
		}
		uniFrom := time.Date(2026, 7, 16, 9, 0, 0, 0, time.UTC)
		uniTo := time.Date(2026, 7, 16, 10, 0, 0, 0, time.UTC)
		if _, err := uniCol.CollectWindow(t.Context(), uniFrom, uniTo, uniEmitter, nil); err != nil {
			t.Fatalf("unifiedaudit CollectWindow: %v", err)
		}

		actByID := map[string]telemetrytest.LogRecord{}
		for _, l := range actRec.LogRecords() {
			actByID[l.Attrs["id"]] = l
		}
		uniByID := map[string]telemetrytest.LogRecord{}
		for _, l := range uniRec.LogRecords() {
			uniByID[l.Attrs["id"]] = l
		}
		return actByID, uniByID
	}

	t.Run("embedded commas quotes and single empty value round-trip unambiguously", func(t *testing.T) {
		const jsonPayload = `{"User-Agent":"Mozilla/5.0 Chrome/151","AppId":"app-guid"}`
		records := []map[string]any{
			{
				"Id":           "extprops-commas-1",
				"CreationTime": "2026-07-16T09:15:00",
				"RecordType":   8,
				"UserType":     0,
				"Operation":    "UserLoggedIn",
				"Workload":     "AzureActiveDirectory",
				"UserKey":      "user-key-1",
				"UserId":       "alice@example.com",
				"ObjectId":     "obj-1",
				"ExtendedProperties": []any{
					map[string]any{"Name": "additionalDetails", "Value": jsonPayload},
					map[string]any{"Name": "EmptyDetail", "Value": ""},
					map[string]any{"Name": "Name,With,Commas", "Value": "ServicePrincipal"},
					map[string]any{"Name": "RequestType", "Value": "OAuth2:Token"},
				},
			},
			{
				"Id":           "extprops-single-empty-1",
				"CreationTime": "2026-07-16T09:16:00",
				"RecordType":   8,
				"UserType":     0,
				"Operation":    "UserLoggedIn",
				"Workload":     "AzureActiveDirectory",
				"UserKey":      "user-key-2",
				"UserId":       "bob@example.com",
				"ObjectId":     "obj-2",
				"ExtendedProperties": []any{
					map[string]any{"Name": "OnlyName", "Value": ""},
				},
			},
		}

		actByID, uniByID := collectBoth(t, records, 0)

		wantNames := []string{"additionalDetails", "EmptyDetail", "Name,With,Commas", "RequestType"}
		wantValues := []string{jsonPayload, "", "ServicePrincipal", "OAuth2:Token"}
		for transport, byID := range map[string]map[string]telemetrytest.LogRecord{
			"activity":     actByID,
			"unifiedaudit": uniByID,
		} {
			gotNames, gotValues := decodePairs(t, transport+"/commas", byID["extprops-commas-1"].Attrs)
			if !slices.Equal(gotNames, wantNames) {
				t.Errorf("%s: names = %q, want %q", transport, gotNames, wantNames)
			}
			if !slices.Equal(gotValues, wantValues) {
				t.Errorf("%s: values = %q, want %q", transport, gotValues, wantValues)
			}

			singleNames, singleValues := decodePairs(t, transport+"/single-empty", byID["extprops-single-empty-1"].Attrs)
			if !slices.Equal(singleNames, []string{"OnlyName"}) {
				t.Errorf("%s: single names = %q, want [OnlyName]", transport, singleNames)
			}
			if !slices.Equal(singleValues, []string{""}) {
				t.Errorf("%s: single values = %q, want [\"\"]", transport, singleValues)
			}
		}
	})

	t.Run("oversized record attribute budget clips names and values in lockstep", func(t *testing.T) {
		const (
			pairCount = 25
			budget    = 3000
		)
		extProps := make([]any, pairCount)
		wantNames := make([]string, pairCount)
		wantValues := make([]string, pairCount)
		for i := range pairCount {
			name := fmt.Sprintf("prop_%02d", i)
			val := fmt.Sprintf(`{"index":%d,"detail":"%s","tag":"a,b"}`, i, strings.Repeat("v", 220))
			extProps[i] = map[string]any{"Name": name, "Value": val}
			wantNames[i] = name
			wantValues[i] = val
		}

		records := []map[string]any{
			{
				"Id":                 "extprops-oversized-1",
				"CreationTime":       "2026-07-16T09:15:00",
				"RecordType":         8,
				"UserType":           0,
				"Operation":          "UserLoggedIn",
				"Workload":           "AzureActiveDirectory",
				"UserKey":            "user-key-oversized",
				"UserId":             "alice@example.com",
				"ObjectId":           "obj-oversized",
				"ExtendedProperties": extProps,
			},
		}

		actByID, uniByID := collectBoth(t, records, budget)

		for transport, byID := range map[string]map[string]telemetrytest.LogRecord{
			"activity":     actByID,
			"unifiedaudit": uniByID,
		} {
			rec, ok := byID["extprops-oversized-1"]
			if !ok {
				t.Fatalf("%s: oversized record was dropped", transport)
			}
			totalBytes := 0
			for k, v := range rec.Attrs {
				totalBytes += len(k) + len(v)
			}
			if totalBytes > budget {
				t.Errorf("%s: clipped record is %d bytes, want <= %d", transport, totalBytes, budget)
			}
			if rec.Attrs[semconv.AttrAttrsTruncated] != "true" {
				t.Errorf("%s: %s = %q, want \"true\"", transport, semconv.AttrAttrsTruncated, rec.Attrs[semconv.AttrAttrsTruncated])
			}

			gotNames, gotValues := decodePairs(t, transport+"/oversized", rec.Attrs)
			if len(gotNames) == 0 || len(gotNames) >= pairCount {
				t.Fatalf("%s: expected partial prefix kept (0 < len < %d), got %d", transport, pairCount, len(gotNames))
			}
			if !slices.Equal(gotNames, wantNames[:len(gotNames)]) {
				t.Errorf("%s: kept names = %q, want prefix %q", transport, gotNames, wantNames[:len(gotNames)])
			}
			if !slices.Equal(gotValues, wantValues[:len(gotValues)]) {
				t.Errorf("%s: kept values do not match original prefix of length %d", transport, len(gotValues))
			}

			truncKeys := strings.Split(rec.Attrs[semconv.AttrAttrsTruncatedKeys], ",")
			for _, key := range []string{semconv.AttrExtendedPropertyNames, semconv.AttrExtendedPropertyValues} {
				if !slices.Contains(truncKeys, key) {
					t.Errorf("%s: %s = %q missing %q", transport, semconv.AttrAttrsTruncatedKeys, rec.Attrs[semconv.AttrAttrsTruncatedKeys], key)
				}
			}
		}
	})
}

// TestM365AuditDLPExportAlignment verifies that exported DLP parallel slice
// groups (dlp_policy_names/ids and dlp_sensitive_type_names/ids/
// dlp_match_confidences/dlp_match_counts) stay unambiguously aligned across
// both transports when policy or sensitive-info-type names contain commas or
// quotes, when optional slots are empty, and when the log attribute budget
// clips an oversized record (#1203).
func TestM365AuditDLPExportAlignment(t *testing.T) {
	const (
		tenantID = "00000000-0000-4000-8000-000000000001"
		orgID    = "00000000-0000-4000-8000-000000000010"
	)

	policyKeys := []string{semconv.AttrDlpPolicyNames, semconv.AttrDlpPolicyIds}
	sitKeys := []string{
		semconv.AttrDlpSensitiveTypeNames,
		semconv.AttrDlpSensitiveTypeIds,
		semconv.AttrDlpMatchConfidences,
		semconv.AttrDlpMatchCounts,
	}

	decodeGroup := func(t *testing.T, label string, attrs map[string]string, keys []string) [][]string {
		t.Helper()
		out := make([][]string, len(keys))
		for i, k := range keys {
			raw, ok := attrs[k]
			if !ok {
				t.Fatalf("%s: expected attribute %s to be present", label, k)
			}
			var vals []string
			if err := json.Unmarshal([]byte(raw), &vals); err != nil {
				t.Fatalf("%s: %s = %q is not a valid JSON string array: %v", label, k, raw, err)
			}
			out[i] = vals
		}
		for i := 1; i < len(out); i++ {
			if len(out[i]) != len(out[0]) {
				t.Fatalf("%s: group %v length mismatch: %s=%d (%q) vs %s=%d (%q)",
					label, keys, keys[0], len(out[0]), out[0], keys[i], len(out[i]), out[i])
			}
		}
		return out
	}

	collectBoth := func(t *testing.T, classicRecords []map[string]any, budget int) (map[string]telemetrytest.LogRecord, map[string]telemetrytest.LogRecord) {
		t.Helper()
		classicPayload, err := json.Marshal(classicRecords)
		if err != nil {
			t.Fatalf("marshal classic records: %v", err)
		}

		unifiedRecords := make([]map[string]any, 0, len(classicRecords))
		for _, c := range classicRecords {
			created, _ := c["CreationTime"].(string)
			unifiedRecords = append(unifiedRecords, map[string]any{
				"id":                 c["Id"],
				"createdDateTime":    created + "Z",
				"auditLogRecordType": "ComplianceDLPSharePoint",
				"operation":          c["Operation"],
				"organizationId":     orgID,
				"service":            c["Workload"],
				"userType":           "Regular",
				"userId":             c["UserKey"],
				"userPrincipalName":  c["UserId"],
				"objectId":           c["ObjectId"],
				"clientIp":           nil,
				"auditData":          c,
			})
		}

		now := time.Now().UTC().Truncate(time.Second)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const feed = "/api/v1.0/" + tenantID + "/activity/feed"
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == feed+"/subscriptions/start" && r.Method == http.MethodPost:
				_, _ = io.WriteString(w, `{"contentType":"DLP.All","status":"enabled"}`)
			case r.URL.Path == feed+"/subscriptions/content" && r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode([]map[string]string{{
					"contentType":       "DLP.All",
					"contentId":         "blob-dlp",
					"contentUri":        "http://" + r.Host + feed + "/audit/blob-dlp",
					"contentCreated":    now.Add(-time.Hour).Format(time.RFC3339),
					"contentExpiration": now.Add(time.Hour).Format(time.RFC3339),
				}})
			case r.URL.Path == feed+"/audit/blob-dlp" && r.Method == http.MethodGet:
				_, _ = w.Write(classicPayload)
			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		actCol := newM365ActivityForParity(t, srv.URL, o365activityclient.ContentDLPAll)
		actRec := telemetrytest.New()
		actEmitter := actRec.Emitter()
		if budget > 0 {
			actEmitter = telemetry.WithAttributeBudget(actEmitter, budget, "m365.activity", tenantID, telemetry.TransportO365Activity)
		}
		if _, err := actCol.CollectWindow(t.Context(), now.Add(-2*time.Hour), now.Add(-30*time.Minute), actEmitter, nil); err != nil {
			t.Fatalf("activity CollectWindow: %v", err)
		}

		uniCol := newM365UnifiedAuditForParity(t, &parityFakeJobClient{records: unifiedRecords})
		uniRec := telemetrytest.New()
		uniEmitter := uniRec.Emitter()
		if budget > 0 {
			uniEmitter = telemetry.WithAttributeBudget(uniEmitter, budget, "m365.unified_audit", tenantID, telemetry.TransportAuditQuery)
		}
		uniFrom := time.Date(2026, 7, 16, 9, 0, 0, 0, time.UTC)
		uniTo := time.Date(2026, 7, 16, 10, 0, 0, 0, time.UTC)
		if _, err := uniCol.CollectWindow(t.Context(), uniFrom, uniTo, uniEmitter, nil); err != nil {
			t.Fatalf("unifiedaudit CollectWindow: %v", err)
		}

		actByID := map[string]telemetrytest.LogRecord{}
		for _, l := range actRec.LogRecords() {
			actByID[l.Attrs["id"]] = l
		}
		uniByID := map[string]telemetrytest.LogRecord{}
		for _, l := range uniRec.LogRecords() {
			uniByID[l.Attrs["id"]] = l
		}
		return actByID, uniByID
	}

	t.Run("embedded commas quotes and empty slots round-trip unambiguously", func(t *testing.T) {
		records := []map[string]any{
			{
				"Id":           "dlp-commas-1",
				"CreationTime": "2026-07-16T09:15:00",
				"RecordType":   11,
				"UserType":     0,
				"Operation":    "DLPRuleMatch",
				"Workload":     "OneDrive",
				"UserKey":      "user-key-1",
				"UserId":       "alice@example.com",
				"ObjectId":     "obj-1",
				"PolicyDetails": []any{
					map[string]any{
						"PolicyName": `Finance, Legal & "PII"`,
						"PolicyId":   "pol-1",
						"Rules": []any{
							map[string]any{
								"RuleName": "Rule 1",
								"ConditionsMatched": map[string]any{
									"SensitiveInformation": []any{
										map[string]any{
											"SensitiveInformationTypeName": `U.K. National Insurance, Tax & "NINO"`,
											"SensitiveType":                "sit-1",
											"Confidence":                   85,
											"Count":                        3,
										},
										map[string]any{
											"SensitiveType": "sit-2",
											"Confidence":    75,
											"Count":         1,
										},
										map[string]any{
											"SensitiveInformationTypeName": `Custom\Secret,Key`,
											"SensitiveType":                "sit-3",
											"Count":                        2,
										},
									},
								},
							},
						},
					},
					map[string]any{
						"PolicyName": "UK, HR Policy",
					},
				},
			},
		}

		actByID, uniByID := collectBoth(t, records, 0)

		wantPolicyNames := []string{`Finance, Legal & "PII"`, "UK, HR Policy"}
		wantPolicyIDs := []string{"pol-1", ""}
		wantSITNames := []string{`U.K. National Insurance, Tax & "NINO"`, "", `Custom\Secret,Key`}
		wantSITIDs := []string{"sit-1", "sit-2", "sit-3"}
		wantConfs := []string{"85", "75", ""}
		wantCounts := []string{"3", "1", "2"}

		for transport, byID := range map[string]map[string]telemetrytest.LogRecord{
			"activity":     actByID,
			"unifiedaudit": uniByID,
		} {
			gotPolicies := decodeGroup(t, transport+"/policies", byID["dlp-commas-1"].Attrs, policyKeys)
			if !slices.Equal(gotPolicies[0], wantPolicyNames) {
				t.Errorf("%s: dlp_policy_names = %q, want %q", transport, gotPolicies[0], wantPolicyNames)
			}
			if !slices.Equal(gotPolicies[1], wantPolicyIDs) {
				t.Errorf("%s: dlp_policy_ids = %q, want %q", transport, gotPolicies[1], wantPolicyIDs)
			}

			gotSITs := decodeGroup(t, transport+"/sits", byID["dlp-commas-1"].Attrs, sitKeys)
			if !slices.Equal(gotSITs[0], wantSITNames) {
				t.Errorf("%s: dlp_sensitive_type_names = %q, want %q", transport, gotSITs[0], wantSITNames)
			}
			if !slices.Equal(gotSITs[1], wantSITIDs) {
				t.Errorf("%s: dlp_sensitive_type_ids = %q, want %q", transport, gotSITs[1], wantSITIDs)
			}
			if !slices.Equal(gotSITs[2], wantConfs) {
				t.Errorf("%s: dlp_match_confidences = %q, want %q", transport, gotSITs[2], wantConfs)
			}
			if !slices.Equal(gotSITs[3], wantCounts) {
				t.Errorf("%s: dlp_match_counts = %q, want %q", transport, gotSITs[3], wantCounts)
			}
		}
	})

	t.Run("oversized DLP record attribute budget clips both parallel groups in lockstep", func(t *testing.T) {
		const (
			policyCount = 20
			sitCount    = 25
			budget      = 3500
		)
		wantPolicyNames := make([]string, policyCount)
		wantPolicyIDs := make([]string, policyCount)
		wantSITNames := make([]string, sitCount)
		wantSITIDs := make([]string, sitCount)
		wantConfs := make([]string, sitCount)
		wantCounts := make([]string, sitCount)

		sis := make([]any, sitCount)
		for i := range sitCount {
			name := fmt.Sprintf("SIT %02d, Region, %s", i, strings.Repeat("s", 160))
			id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
			conf := 70 + (i % 30)
			count := i + 1
			sis[i] = map[string]any{
				"SensitiveInformationTypeName": name,
				"SensitiveType":                id,
				"Confidence":                   conf,
				"Count":                        count,
			}
			wantSITNames[i] = name
			wantSITIDs[i] = id
			wantConfs[i] = fmt.Sprintf("%d", conf)
			wantCounts[i] = fmt.Sprintf("%d", count)
		}

		policies := make([]any, policyCount)
		for i := range policyCount {
			name := fmt.Sprintf("Policy %02d, Global, %s", i, strings.Repeat("p", 160))
			id := fmt.Sprintf("pol-%02d", i)
			pd := map[string]any{
				"PolicyName": name,
				"PolicyId":   id,
			}
			if i == 0 {
				pd["Rules"] = []any{
					map[string]any{
						"RuleName": "Rule 1",
						"ConditionsMatched": map[string]any{
							"SensitiveInformation": sis,
						},
					},
				}
			}
			policies[i] = pd
			wantPolicyNames[i] = name
			wantPolicyIDs[i] = id
		}

		records := []map[string]any{
			{
				"Id":            "dlp-oversized-1",
				"CreationTime":  "2026-07-16T09:15:00",
				"RecordType":    11,
				"UserType":      0,
				"Operation":     "DLPRuleMatch",
				"Workload":      "OneDrive",
				"UserKey":       "user-key-oversized",
				"UserId":        "alice@example.com",
				"ObjectId":      "obj-oversized",
				"PolicyDetails": policies,
			},
		}

		actByID, uniByID := collectBoth(t, records, budget)

		for transport, byID := range map[string]map[string]telemetrytest.LogRecord{
			"activity":     actByID,
			"unifiedaudit": uniByID,
		} {
			rec, ok := byID["dlp-oversized-1"]
			if !ok {
				t.Fatalf("%s: oversized DLP record was dropped", transport)
			}
			totalBytes := 0
			for k, v := range rec.Attrs {
				totalBytes += len(k) + len(v)
			}
			if totalBytes > budget {
				t.Errorf("%s: clipped record is %d bytes, want <= %d", transport, totalBytes, budget)
			}
			if rec.Attrs[semconv.AttrAttrsTruncated] != "true" {
				t.Errorf("%s: %s = %q, want \"true\"", transport, semconv.AttrAttrsTruncated, rec.Attrs[semconv.AttrAttrsTruncated])
			}

			gotPolicies := decodeGroup(t, transport+"/oversized-policies", rec.Attrs, policyKeys)
			pn := len(gotPolicies[0])
			if pn == 0 || pn >= policyCount {
				t.Fatalf("%s: expected partial policy prefix kept (0 < len < %d), got %d", transport, policyCount, pn)
			}
			if !slices.Equal(gotPolicies[0], wantPolicyNames[:pn]) || !slices.Equal(gotPolicies[1], wantPolicyIDs[:pn]) {
				t.Errorf("%s: kept policy prefix of length %d does not match original", transport, pn)
			}

			gotSITs := decodeGroup(t, transport+"/oversized-sits", rec.Attrs, sitKeys)
			sn := len(gotSITs[0])
			if sn == 0 || sn >= sitCount {
				t.Fatalf("%s: expected partial SIT prefix kept (0 < len < %d), got %d", transport, sitCount, sn)
			}
			if !slices.Equal(gotSITs[0], wantSITNames[:sn]) ||
				!slices.Equal(gotSITs[1], wantSITIDs[:sn]) ||
				!slices.Equal(gotSITs[2], wantConfs[:sn]) ||
				!slices.Equal(gotSITs[3], wantCounts[:sn]) {
				t.Errorf("%s: kept SIT prefix of length %d does not match original", transport, sn)
			}

			truncKeys := strings.Split(rec.Attrs[semconv.AttrAttrsTruncatedKeys], ",")
			for _, key := range append(slices.Clone(policyKeys), sitKeys...) {
				if !slices.Contains(truncKeys, key) {
					t.Errorf("%s: %s = %q missing %q", transport, semconv.AttrAttrsTruncatedKeys, rec.Attrs[semconv.AttrAttrsTruncatedKeys], key)
				}
			}
		}
	})
}
