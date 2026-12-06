package scalegraph

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

type pageForTest struct {
	Next string `json:"@odata.nextLink"`
	Rows []struct {
		ID      string    `json:"id"`
		Created time.Time `json:"createdDateTime"`
		Types   []string  `json:"signInEventTypes"`
	} `json:"value"`
}

func TestGraphFollowsOpaqueInventoryLinks(t *testing.T) {
	g := NewGraph(Scenario{Users: 2001, EntraDevices: 1100, ManagedDevices: 1250}, time.Now().UTC())
	for _, tc := range []struct {
		path        string
		kind, count int
	}{
		{"/users", 1, 2001}, {"/devices", 2, 1100}, {managedPath, 3, 1250},
	} {
		t.Run(tc.path, func(t *testing.T) {
			u := graphOrigin + "/v1.0" + tc.path + "?$select=id"
			rows, pages := 0, 0
			for u != "" && pages < 5 {
				req := httptest.NewRequest(http.MethodGet, u, nil)
				req.Header.Set("Prefer", "odata.maxpagesize=999")
				r := httptest.NewRecorder()
				g.ServeHTTP(r, req)
				p := decodePage(t, r)
				if len(p.Rows) != min(999, tc.count-rows) {
					t.Fatalf("page %d returned %d rows after %d, total %d", pages, len(p.Rows), rows, tc.count)
				}
				for _, row := range p.Rows {
					if row.ID != uid(tc.kind, rows) {
						t.Fatalf("page %d row %d returned %q", pages, rows, row.ID)
					}
					rows++
				}
				u = p.Next
				pages++
			}
			if rows != tc.count || u != "" {
				t.Fatalf("walk stopped after %d rows at %q, want %d rows and a terminal page", rows, u, tc.count)
			}
		})
	}
}

func TestGraphWindowSortAndReportingThrottle(t *testing.T) {
	anchor := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := NewGraph(Scenario{SignInsPerDay: 108_000}, anchor) // Non-interactive: one event per second.
	from, to := anchor.Add(-time.Minute), anchor.Add(-time.Minute+4*time.Second)
	q := url.Values{
		"$top": {"2"}, "$orderby": {"createdDateTime desc"},
		"$filter": {fmt.Sprintf("createdDateTime gt %s and createdDateTime le %s and (signInEventTypes/any(t: t eq 'nonInteractiveUser'))", from.Format(time.RFC3339), to.Format(time.RFC3339))},
	}
	u := graphOrigin + "/beta/auditLogs/signIns?" + q.Encode()
	get := func(address string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		g.ServeHTTP(r, httptest.NewRequest(http.MethodGet, address, nil))
		return r
	}
	first := decodePage(t, get(u))
	if len(first.Rows) != 2 || first.Next == "" || !first.Rows[0].Created.Equal(to) || !first.Rows[1].Created.Equal(to.Add(-time.Second)) {
		t.Fatalf("descending first page: %+v", first)
	}
	second := decodePage(t, get(first.Next))
	if len(second.Rows) != 2 || second.Next != "" || !second.Rows[1].Created.Equal(from.Add(time.Second)) || len(second.Rows[1].Types) != 1 || second.Rows[1].Types[0] != "nonInteractiveUser" {
		t.Fatalf("exclusive lower bound, slice or terminal page: %+v", second)
	}
	q.Set("$orderby", "createdDateTime asc")
	firstAscending := decodePage(t, get(graphOrigin+"/beta/auditLogs/signIns?"+q.Encode()))
	if len(firstAscending.Rows) != 2 || !firstAscending.Rows[0].Created.Equal(from.Add(time.Second)) {
		t.Fatalf("ascending first page: %+v", firstAscending)
	}
	for range 2 {
		_ = decodePage(t, get(u))
	}
	limited := get(u)
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") != "" {
		t.Fatalf("sixth reporting response: status %d, headers %v", limited.Code, limited.Header())
	}
}

func TestGraphBatchThrottlesOnlyMatchingDevice(t *testing.T) {
	g := NewGraph(Scenario{ManagedDevices: 3, Batch429Every: 2}, time.Now().UTC())
	var items []subrequest
	for i := range 3 {
		items = append(items, subrequest{ID: fmt.Sprint(i), Method: http.MethodGet, URL: managedPath + "/" + uid(3, i) + "?$select=id,hardwareInformation"})
	}
	b, err := json.Marshal(map[string][]subrequest{"requests": items})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRecorder()
	g.ServeHTTP(r, httptest.NewRequest(http.MethodPost, graphOrigin+"/beta/$batch", bytes.NewReader(b)))
	var out struct {
		Responses []struct {
			ID     string
			Status int
			Body   struct {
				ID                  string
				HardwareInformation map[string]any
			}
		}
	}
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if r.Code != http.StatusOK || len(out.Responses) != 3 || r.Header().Get("Retry-After") != "" {
		t.Fatalf("batch envelope: %d %s", r.Code, r.Body)
	}
	for k, row := range out.Responses {
		i := 2 - k
		if row.ID != fmt.Sprint(i) {
			t.Fatalf("batch response %d was not keyed out of order: %+v", k, row)
		}
		if i == 1 {
			if row.Status != http.StatusTooManyRequests || row.Body.ID != "" {
				t.Fatalf("middle device should be throttled: %+v", row)
			}
		} else if row.Status != http.StatusOK || row.Body.ID != uid(3, i) || len(row.Body.HardwareInformation) == 0 {
			t.Fatalf("successful sibling %d: %+v", i, row)
		}
	}
	retry, err := json.Marshal(map[string][]subrequest{"requests": items[1:2]})
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRecorder()
	g.ServeHTTP(r, httptest.NewRequest(http.MethodPost, graphOrigin+"/beta/$batch", bytes.NewReader(retry)))
	out.Responses = nil
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if r.Code != http.StatusOK || len(out.Responses) != 1 || out.Responses[0].Status != http.StatusOK ||
		out.Responses[0].ID != items[1].ID || out.Responses[0].Body.ID != uid(3, 1) {
		t.Fatalf("retry of the throttled device did not recover: %d %s", r.Code, r.Body)
	}
}

func decodePage(t *testing.T, r *httptest.ResponseRecorder) pageForTest {
	t.Helper()
	var out pageForTest
	if r.Code != http.StatusOK {
		t.Fatalf("Graph status %d: %s", r.Code, r.Body)
	}
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatalf("read Graph page: %v", err)
	}
	return out
}

func TestParseEventRequest(t *testing.T) {
	from := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 6, 12, 20, 0, 0, time.UTC)

	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{
			raw:  fmt.Sprintf("%s/v1.0/auditLogs/signIns?%s", graphOrigin, url.Values{"$filter": {fmt.Sprintf("createdDateTime ge %s and createdDateTime le %s", from.Format(time.RFC3339), to.Format(time.RFC3339))}, "$orderby": {"createdDateTime asc"}}.Encode()),
			want: "entra.signins.interactive",
			ok:   true,
		},
		{
			raw:  fmt.Sprintf("%s/beta/auditLogs/signIns?%s", graphOrigin, url.Values{"$filter": {fmt.Sprintf("createdDateTime ge %s and createdDateTime le %s and (signInEventTypes/any(t: t eq 'nonInteractiveUser'))", from.Format(time.RFC3339), to.Format(time.RFC3339))}, "$orderby": {"createdDateTime asc"}}.Encode()),
			want: "entra.signins.non_interactive",
			ok:   true,
		},
		{
			raw:  fmt.Sprintf("%s/v1.0/auditLogs/directoryAudits?%s", graphOrigin, url.Values{"$filter": {fmt.Sprintf("activityDateTime ge %s and activityDateTime le %s", from.Format(time.RFC3339), to.Format(time.RFC3339))}, "$orderby": {"activityDateTime asc"}}.Encode()),
			want: "entra.directory_audits",
			ok:   true,
		},
		{
			raw: graphOrigin + "/v1.0/users/$count",
			ok:  false,
		},
	}
	for _, tc := range cases {
		gotName, gotFrom, gotTo, gotOK := ParseEventRequest(tc.raw)
		if gotOK != tc.ok || gotName != tc.want {
			t.Errorf("ParseEventRequest(%q) = (%q, %v), want (%q, %v)", tc.raw, gotName, gotOK, tc.want, tc.ok)
			continue
		}
		if tc.ok && (!gotFrom.Equal(from) || !gotTo.Equal(to)) {
			t.Errorf("ParseEventRequest(%q) window = [%v, %v], want [%v, %v]", tc.raw, gotFrom, gotTo, from, to)
		}
	}
}
