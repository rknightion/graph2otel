package livecontract

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/graphclient"
)

func endpoint(t *testing.T, id string) Endpoint {
	t.Helper()
	for _, ep := range Manifest() {
		if ep.ID == id {
			return ep
		}
	}
	t.Fatalf("no manifest endpoint %q", id)
	return Endpoint{}
}

const skuOK = `{"value":[{"id":"x","skuPartNumber":"SKU","consumedUnits":3,"capabilityStatus":"Enabled","prepaidUnits":{"enabled":5}}]}`

func TestCheckShapeAccepts(t *testing.T) {
	oc, err := CheckShape(endpoint(t, "subscribedSkus"), []byte(skuOK))
	if err != nil || oc != OutcomeChecked {
		t.Fatalf("got (%v, %v), want checked", oc, err)
	}
}

// AC3: a broken shape assumption must fail, for the right reason. Each case
// mutates one thing the mapper relies on and wants the error to name that field.
func TestCheckShapeRejectsBrokenAssumption(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"renamed field", strings.Replace(skuOK, "skuPartNumber", "skuPartNum", 1), `"skuPartNumber" missing`},
		{"retyped field", strings.Replace(skuOK, `"consumedUnits":3`, `"consumedUnits":"3"`, 1), `"consumedUnits" is string, want number`},
		{"null non-nullable", strings.Replace(skuOK, `"Enabled"`, "null", 1), `"capabilityStatus" is null`},
		{"object became array", strings.Replace(skuOK, `{"enabled":5}`, "[5]", 1), `"prepaidUnits" is array, want object`},
		{"no value array", `{"error":{}}`, `no "value" array`},
		{"not json", `<html>`, "not a JSON object"},
		{"value not objects", `{"value":[1,2]}`, "not an array of objects"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oc, err := CheckShape(endpoint(t, "subscribedSkus"), []byte(c.body))
			if err == nil {
				t.Fatalf("accepted a broken shape (outcome %q)", oc)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not name %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "subscribedSkus") || !strings.Contains(err.Error(), "entra.licensing") {
				t.Fatalf("error %q does not name the endpoint and its collector", err)
			}
		})
	}
}

func TestCheckShapeEmptyIsNotAFailure(t *testing.T) {
	oc, err := CheckShape(endpoint(t, "subscribedSkus"), []byte(`{"value":[]}`))
	if err != nil || oc != OutcomeEmpty {
		t.Fatalf("got (%v, %v), want empty with no error", oc, err)
	}
}

// A null or missing "value" is drift, never an empty collection; only a present [] is.
func TestCheckShapeNullAndMissingValueAreNotEmpty(t *testing.T) {
	ep := endpoint(t, "subscribedSkus")
	for name, body := range map[string]string{"null": `{"value":null}`, "missing": `{}`, "missing with odata": `{"@odata.context":"x"}`} {
		oc, err := CheckShape(ep, []byte(body))
		if err == nil || oc == OutcomeEmpty || !strings.Contains(err.Error(), "subscribedSkus") {
			t.Errorf("%s: got (%q, %v), want a shape error naming the endpoint", name, oc, err)
		}
	}
	if oc, err := CheckShape(ep, []byte(`{"value":[]}`)); err != nil || oc != OutcomeEmpty {
		t.Errorf("[]: got (%q, %v), want empty", oc, err)
	}
}

func TestCheckShapeNullableMayBeNull(t *testing.T) {
	body := `{"value":[{"id":"a","deviceName":null,"complianceState":"compliant","operatingSystem":"Windows","isEncrypted":true,"lastSyncDateTime":null,"serialNumber":null,"userPrincipalName":null,"osVersion":null,"model":null,"manufacturer":null,"wiFiMacAddress":null,"partnerReportedThreatState":"unknown","complianceGracePeriodExpirationDateTime":null}]}`
	if _, err := CheckShape(endpoint(t, "managedDevices"), []byte(body)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckShapeInteractiveSignIn(t *testing.T) {
	ep := endpoint(t, "signIns")
	// Synthetic v1.0 interactive sign-in shape: omits signInEventTypes, which
	// the default v1.0 /auditLogs/signIns collection does not return.
	const okBody = `{"value":[{"id":"s1","createdDateTime":"2026-07-17T14:10:02Z","correlationId":"c1","appId":"a1","appDisplayName":"App","resourceDisplayName":"Resource","resourceId":"r1","ipAddress":"2001:db8::1","clientAppUsed":"Browser","conditionalAccessStatus":"success","riskLevelDuringSignIn":"none","riskState":"none","location":{"countryOrRegion":"GB"},"status":{"errorCode":0},"userPrincipalName":"user@example.com","userId":"u1"}]}`
	if oc, err := CheckShape(ep, []byte(okBody)); err != nil || oc != OutcomeChecked {
		t.Fatalf("valid interactive sign-in: got (%v, %v), want checked", oc, err)
	}
	missing := strings.Replace(okBody, `"clientAppUsed":"Browser",`, "", 1)
	if _, err := CheckShape(ep, []byte(missing)); err == nil || !strings.Contains(err.Error(), `"clientAppUsed" missing`) || !strings.Contains(err.Error(), "entra.signins.interactive") {
		t.Fatalf("missing field error = %v, want clientAppUsed missing and entra.signins.interactive", err)
	}
}

func TestCheckShapeNeverEchoesValues(t *testing.T) {
	body := `{"value":[{"id":"secret-tenant-value","skuPartNumber":7}]}`
	_, err := CheckShape(endpoint(t, "subscribedSkus"), []byte(body))
	if err == nil || strings.Contains(err.Error(), "secret-tenant-value") {
		t.Fatalf("error must exist and carry no response value: %v", err)
	}
}

// Beta collection fixture taken from the collector's live-captured shape.
const wfaBetaOK = `{"value":[{"id":"d1","deviceName":"HOST-1","serialNumber":"SN1","manufacturer":"Acme","model":"ModelX","ownership":"Corporate","osDescription":"Windows","osVersion":"10.0.26120","upgradeEligibility":"upgraded","ramCheckFailed":false,"storageCheckFailed":false,"processorCoreCountCheckFailed":false,"processorSpeedCheckFailed":false,"tpmCheckFailed":false,"secureBootCheckFailed":false,"processorFamilyCheckFailed":false,"processor64BitCheckFailed":false,"osCheckFailed":false,"workFromAnywhereScore":null,"windowsScore":null,"cloudManagementScore":null,"cloudIdentityScore":null,"cloudProvisioningScore":null,"healthStatus":"unknown"}]}`

func TestCheckShapeBetaCollection(t *testing.T) {
	ep := endpoint(t, "uxaWorkFromAnywhereMetricDevices")
	if oc, err := CheckShape(ep, []byte(wfaBetaOK)); err != nil || oc != OutcomeChecked {
		t.Fatalf("uxaWorkFromAnywhereMetricDevices valid sample: got (%v, %v), want checked", oc, err)
	}

	cases := []struct {
		name, body, want string
	}{
		{"missing field", strings.Replace(wfaBetaOK, `"upgradeEligibility":"upgraded",`, "", 1), `"upgradeEligibility" missing`},
		{"wrong type", strings.Replace(wfaBetaOK, `"ramCheckFailed":false`, `"ramCheckFailed":1`, 1), `"ramCheckFailed" is number, want bool`},
		{"null non-nullable", strings.Replace(wfaBetaOK, `"healthStatus":"unknown"`, `"healthStatus":null`, 1), `"healthStatus" is null, want string`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oc, err := CheckShape(ep, []byte(c.body))
			if err == nil {
				t.Fatalf("accepted broken beta collection (outcome %q)", oc)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not name %q", err, c.want)
			}
			if !strings.Contains(err.Error(), ep.ID) || !strings.Contains(err.Error(), ep.UsedBy) {
				t.Fatalf("error %q does not name endpoint and collector", err)
			}
		})
	}

	secretBody := `{"value":[{"id":"secret-device-id","healthStatus":99}]}`
	_, err := CheckShape(ep, []byte(secretBody))
	if err == nil || strings.Contains(err.Error(), "secret-device-id") || strings.Contains(err.Error(), "99") {
		t.Fatalf("beta collection error must exist and carry no response values: %v", err)
	}
}

const anomalySingleOK = `{"lowSeverityAnomalyCount":0,"mediumSeverityAnomalyCount":0,"highSeverityAnomalyCount":0,"informationalSeverityAnomalyCount":0}`

func TestCheckShapeSingleObject(t *testing.T) {
	ep := endpoint(t, "uxaAnomalySeverityOverview")
	if oc, err := CheckShape(ep, []byte(anomalySingleOK)); err != nil || oc != OutcomeChecked {
		t.Fatalf("valid single object: got (%v, %v), want checked", oc, err)
	}

	cases := []struct {
		name, body, want string
	}{
		{"missing field", strings.Replace(anomalySingleOK, `"highSeverityAnomalyCount":0,`, "", 1), `"highSeverityAnomalyCount" missing`},
		{"wrong type", strings.Replace(anomalySingleOK, `"lowSeverityAnomalyCount":0`, `"lowSeverityAnomalyCount":"secret-val"`, 1), `"lowSeverityAnomalyCount" is string, want number`},
		{"null non-nullable", strings.Replace(anomalySingleOK, `"mediumSeverityAnomalyCount":0`, `"mediumSeverityAnomalyCount":null`, 1), `"mediumSeverityAnomalyCount" is null, want number`},
		{"empty object", `{}`, `"highSeverityAnomalyCount" missing`},
		{"array instead of object", `[]`, "not a JSON object"},
		{"json null", `null`, "not a JSON object"},
		{"not json", `<html>`, "not a JSON object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oc, err := CheckShape(ep, []byte(c.body))
			if err == nil {
				t.Fatalf("accepted broken single object (outcome %q)", oc)
			}
			if oc == OutcomeEmpty {
				t.Fatalf("single object must never return OutcomeEmpty")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not name %q", err, c.want)
			}
			if !strings.Contains(err.Error(), ep.ID) || !strings.Contains(err.Error(), ep.UsedBy) {
				t.Fatalf("error %q does not name endpoint and collector", err)
			}
			if strings.Contains(err.Error(), "secret-val") {
				t.Fatalf("single-object error leaked a response value: %v", err)
			}
		})
	}
}

// A $count segment answers 415 to the client's default Accept: application/json,
// which the first scheduled live run hit. The collectors send text/plain for it
// (collectors.Count), so every Count endpoint in the manifest must too, or the live
// suite fails on a request the collectors never make.
func TestCountEndpointsAskForPlainText(t *testing.T) {
	seen := 0
	for _, ep := range Manifest() {
		if !ep.Count {
			continue
		}
		seen++
		if got := ep.Headers["Accept"]; got != "text/plain" {
			t.Errorf("%s: Accept = %q, want text/plain (Graph returns 415 for application/json on $count)", ep.ID, got)
		}
		if got := ep.Headers["ConsistencyLevel"]; got != "eventual" {
			t.Errorf("%s: ConsistencyLevel = %q, want eventual", ep.ID, got)
		}
	}
	if seen == 0 {
		t.Fatal("the manifest has no Count endpoint; this test proves nothing")
	}
}

func TestCheckShapeCount(t *testing.T) {
	ep := endpoint(t, "usersCount")
	if oc, err := CheckShape(ep, []byte("42\n")); err != nil || oc != OutcomeChecked {
		t.Fatalf("bare integer: (%v, %v)", oc, err)
	}
	if _, err := CheckShape(ep, []byte(`{"value":[]}`)); err == nil {
		t.Fatal("a JSON object is not a $count body")
	}
}

func TestClassifyDistinguishesMisconfiguration(t *testing.T) {
	for _, code := range []int{401, 403} {
		err := fmt.Errorf("wrapped: %w", &graphclient.HTTPStatusError{Method: "GET", StatusCode: code})
		if oc, ok := Classify(err); !ok || oc != OutcomeMisconfigured {
			t.Errorf("%d: got (%v, %v), want misconfigured", code, oc, ok)
		}
	}
	for _, err := range []error{
		&graphclient.HTTPStatusError{StatusCode: 404},
		&graphclient.HTTPStatusError{StatusCode: 400},
		&graphclient.HTTPStatusError{StatusCode: 500},
		errors.New("dial tcp: i/o timeout"),
	} {
		if oc, ok := Classify(err); ok {
			t.Errorf("%v classified as %v; only 401/403 are misconfiguration", err, oc)
		}
	}
}

// Per #906 triage, Manifest() holds both v1.0 (Beta: false) and beta (Beta: true)
// relative paths; RequestURL() selects BaseURL or BetaBaseURL accordingly.
func TestManifestIsWellFormedAndUnique(t *testing.T) {
	seen := map[string]bool{}
	betaCount := 0
	for _, ep := range Manifest() {
		if seen[ep.ID] {
			t.Errorf("duplicate id %q", ep.ID)
		}
		seen[ep.ID] = true
		if !strings.HasPrefix(ep.Path, "/") || strings.HasPrefix(ep.Path, "/v1.0/") || strings.HasPrefix(ep.Path, "/beta/") {
			t.Errorf("%s: path %q must be a version-relative path starting with /", ep.ID, ep.Path)
		}
		if ep.Count && ep.Single {
			t.Errorf("%s: cannot be both Count and Single", ep.ID)
		}
		if ep.UsedBy == "" {
			t.Errorf("%s: UsedBy is empty", ep.ID)
		}
		if !ep.Count && len(ep.Fields) == 0 {
			t.Errorf("%s: no fields to check", ep.ID)
		}
		wantPrefix := BaseURL + "/"
		if ep.Beta {
			betaCount++
			wantPrefix = BetaBaseURL + "/"
		}
		if !strings.HasPrefix(ep.RequestURL(), wantPrefix) {
			t.Errorf("%s: RequestURL() = %q, want prefix %q", ep.ID, ep.RequestURL(), wantPrefix)
		}
		if u, err := url.Parse(ep.RequestURL()); err != nil {
			t.Errorf("%s: RequestURL() invalid: %v", ep.ID, err)
		} else if sel := u.Query().Get("$select"); sel != "" {
			var wantSelect []string
			for _, f := range strings.Split(sel, ",") {
				wantSelect = append(wantSelect, strings.TrimSpace(f))
			}
			var gotFields []string
			for _, f := range ep.Fields {
				gotFields = append(gotFields, f.Name)
			}
			sort.Strings(wantSelect)
			sort.Strings(gotFields)
			if strings.Join(wantSelect, ",") != strings.Join(gotFields, ",") {
				t.Errorf("%s: $select=%v does not match Fields=%v", ep.ID, wantSelect, gotFields)
			}
		}
	}
	if betaCount == 0 {
		t.Fatal("manifest has no beta endpoints")
	}
}

func TestBetaEndpointsMatchCollectorQueriesAndHeaders(t *testing.T) {
	signInCases := []struct {
		id, eventType string
	}{
		{"signInsNonInteractive", "nonInteractiveUser"},
		{"signInsServicePrincipal", "servicePrincipal"},
		{"signInsManagedIdentity", "managedIdentity"},
	}
	for _, tc := range signInCases {
		ep := endpoint(t, tc.id)
		if !ep.Beta {
			t.Errorf("%s must select Beta", tc.id)
		}
		u, err := url.Parse(ep.RequestURL())
		if err != nil {
			t.Fatalf("%s invalid URL: %v", tc.id, err)
		}
		q := u.Query()
		if !strings.Contains(q.Get("$filter"), tc.eventType) {
			t.Errorf("%s $filter = %q, want %q", tc.id, q.Get("$filter"), tc.eventType)
		}
		if q.Get("$orderby") != "createdDateTime asc" {
			t.Errorf("%s $orderby = %q, want createdDateTime asc", tc.id, q.Get("$orderby"))
		}
	}

	for _, id := range []string{
		"managedDevicesBeta",
		"uxaBaselines",
		"uxaBatteryHealthDevicePerformance",
		"uxaResourcePerformance",
		"uxaWorkFromAnywhereMetricDevices",
		"uxaAppHealthDevicePerformance",
	} {
		ep := endpoint(t, id)
		if got := ep.Headers["Prefer"]; got != "odata.maxpagesize=999" {
			t.Errorf("%s Prefer header = %q, want odata.maxpagesize=999", id, got)
		}
	}

	if ep := endpoint(t, "uxaAnomalySeverityOverview"); !ep.Single || !ep.Beta {
		t.Errorf("uxaAnomalySeverityOverview must have Beta=true and Single=true")
	}
	if ep := endpoint(t, "managedDevicesBeta"); !strings.Contains(ep.Path, "$select=id,deviceName") {
		t.Errorf("managedDevicesBeta Path = %q, want $select=id,deviceName", ep.Path)
	}
}

func reconcileBetaSurface(surfacePaths []string, manifest []Endpoint, exclusions []ExcludedOperation) []string {
	var errs []string
	surface := make(map[string]bool, len(surfacePaths))
	for _, p := range surfacePaths {
		surface[p] = true
	}

	contracted := make(map[string]bool)
	for _, ep := range manifest {
		if !ep.Beta {
			continue
		}
		sp := ep.SurfacePath()
		contracted[sp] = true
		if !surface[sp] {
			errs = append(errs, fmt.Sprintf("beta manifest entry %s (%s) is not in spec/graph-beta-surface.json", ep.ID, sp))
		}
	}

	excluded := make(map[string]bool)
	for _, ex := range exclusions {
		if strings.TrimSpace(ex.Reason) == "" {
			errs = append(errs, fmt.Sprintf("exclusion for %s has an empty reason", ex.Path))
		}
		if excluded[ex.Path] {
			errs = append(errs, fmt.Sprintf("duplicate exclusion for %s", ex.Path))
		}
		excluded[ex.Path] = true
		if !surface[ex.Path] {
			errs = append(errs, fmt.Sprintf("exclusion %s is not in spec/graph-beta-surface.json", ex.Path))
		}
		if contracted[ex.Path] {
			errs = append(errs, fmt.Sprintf("operation %s is in both Manifest() and BetaExclusions()", ex.Path))
		}
	}

	for p := range surface {
		if !contracted[p] && !excluded[p] {
			errs = append(errs, fmt.Sprintf("surface operation %s is neither in Manifest() nor in BetaExclusions()", p))
		}
	}
	sort.Strings(errs)
	return errs
}

func TestBetaSurfaceMatchesManifestAndExclusions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "graph-beta-surface.json"))
	if err != nil {
		t.Fatalf("read graph-beta-surface.json: %v", err)
	}
	var man struct {
		Packages []struct {
			Operations []struct {
				Path string `json:"path"`
			} `json:"operations"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatalf("decode graph-beta-surface.json: %v", err)
	}
	var surfacePaths []string
	for _, p := range man.Packages {
		for _, op := range p.Operations {
			surfacePaths = append(surfacePaths, op.Path)
		}
	}
	if len(surfacePaths) == 0 {
		t.Fatal("spec/graph-beta-surface.json has no operations")
	}

	if errs := reconcileBetaSurface(surfacePaths, Manifest(), BetaExclusions()); len(errs) > 0 {
		t.Fatalf("beta surface coverage mismatch:\n  %s", strings.Join(errs, "\n  "))
	}
}

// Prove the reconciliation check fails in both directions.
func TestReconcileBetaSurfaceDetectsBothDirections(t *testing.T) {
	surface := []string{"/a", "/b"}
	if errs := reconcileBetaSurface(surface, []Endpoint{{ID: "a", Beta: true, Path: "/a"}}, nil); len(errs) == 0 || !strings.Contains(errs[0], "/b") {
		t.Errorf("expected uncovered surface op /b to fail, got %v", errs)
	}
	if errs := reconcileBetaSurface(surface, []Endpoint{{ID: "a", Beta: true, Path: "/a"}, {ID: "c", Beta: true, Path: "/c"}}, []ExcludedOperation{{Path: "/b", Reason: "r"}}); len(errs) == 0 || !strings.Contains(errs[0], "/c") {
		t.Errorf("expected extra manifest op /c to fail, got %v", errs)
	}
	if errs := reconcileBetaSurface(surface, []Endpoint{{ID: "a", Beta: true, Path: "/a"}}, []ExcludedOperation{{Path: "/b", Reason: "r"}, {Path: "/d", Reason: "r"}}); len(errs) == 0 || !strings.Contains(errs[0], "/d") {
		t.Errorf("expected extra exclusion /d to fail, got %v", errs)
	}
	if errs := reconcileBetaSurface(surface, []Endpoint{{ID: "a", Beta: true, Path: "/a"}}, []ExcludedOperation{{Path: "/a", Reason: "r"}, {Path: "/b", Reason: "r"}}); len(errs) == 0 || !strings.Contains(errs[0], "/a") {
		t.Errorf("expected overlap on /a to fail, got %v", errs)
	}
}
