package main

import (
	"context"
	"encoding/json"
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
	if got := actByID["parity-classic-1"].Attrs["extended_property_names"]; got != "UserAgent,EmptyDetail,RequestType" {
		t.Errorf("parity-classic-1 (activity): extended_property_names = %q, want UserAgent,EmptyDetail,RequestType", got)
	}
	if got := actByID["parity-classic-1"].Attrs["extended_property_values"]; got != "Go-http-client/2.0,,OAuth2:Token" {
		t.Errorf("parity-classic-1 (activity): extended_property_values = %q, want Go-http-client/2.0,,OAuth2:Token", got)
	}
	if got := uniByID["parity-classic-1"].Attrs["extended_property_names"]; got != "UserAgent,EmptyDetail,RequestType" {
		t.Errorf("parity-classic-1 (unifiedaudit): extended_property_names = %q, want UserAgent,EmptyDetail,RequestType", got)
	}
	if got := uniByID["parity-classic-1"].Attrs["extended_property_values"]; got != "Go-http-client/2.0,,OAuth2:Token" {
		t.Errorf("parity-classic-1 (unifiedaudit): extended_property_values = %q, want Go-http-client/2.0,,OAuth2:Token", got)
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
