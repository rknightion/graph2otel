package main

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/livecontract"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

type recordingLiveContractGraph struct {
	urls []string
}

func (g *recordingLiveContractGraph) RawGet(_ context.Context, rawURL string) ([]byte, error) {
	g.urls = append(g.urls, rawURL)
	if strings.Contains(rawURL, "managedDeviceOverview") {
		return []byte(`{}`), nil
	}
	return []byte(`{"value":[]}`), nil
}

func (g *recordingLiveContractGraph) RawGetWithHeaders(ctx context.Context, rawURL string, _ map[string]string) ([]byte, error) {
	return g.RawGet(ctx, rawURL)
}

func (g *recordingLiveContractGraph) RawPost(_ context.Context, _ string, _ []byte, _ map[string]string) ([]byte, error) {
	return []byte(`{"responses":[]}`), nil
}

func parseSelectFields(t *testing.T, rawURL string) []string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse URL %q: %v", rawURL, err)
	}
	raw := u.Query().Get("$select")
	if raw == "" {
		t.Fatalf("URL %q has no $select query parameter", rawURL)
	}
	fields := strings.Split(raw, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	sort.Strings(fields)
	return fields
}

func manifestEndpointByID(t *testing.T, id string) livecontract.Endpoint {
	t.Helper()
	for _, ep := range livecontract.Manifest() {
		if ep.ID == id {
			return ep
		}
	}
	t.Fatalf("livecontract.Manifest() missing endpoint %q", id)
	return livecontract.Endpoint{}
}

func fieldNames(fields []livecontract.Field) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f.Name
	}
	sort.Strings(out)
	return out
}

func diffMissing(have, want []string) []string {
	set := make(map[string]bool, len(have))
	for _, h := range have {
		set[h] = true
	}
	var missing []string
	for _, w := range want {
		if !set[w] {
			missing = append(missing, w)
		}
	}
	return missing
}

// TestLiveContractUsedByMatchesRegisteredCollectors verifies that every UsedBy
// entry in livecontract.Manifest() names real registered collectors whose
// Experimental() beta status matches the endpoint's Beta flag.
func TestLiveContractUsedByMatchesRegisteredCollectors(t *testing.T) {
	byName := collectorsByName(t)

	for _, ep := range livecontract.Manifest() {
		if strings.TrimSpace(ep.UsedBy) == "" {
			t.Errorf("%s: UsedBy is empty", ep.ID)
			continue
		}
		seen := map[string]bool{}
		for _, part := range strings.Split(ep.UsedBy, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				t.Errorf("%s: UsedBy %q contains an empty collector name", ep.ID, ep.UsedBy)
				continue
			}
			if seen[name] {
				t.Errorf("%s: UsedBy %q repeats collector %q", ep.ID, ep.UsedBy, name)
				continue
			}
			seen[name] = true

			c, ok := byName[name]
			if !ok {
				t.Errorf("%s: UsedBy references unregistered collector %q", ep.ID, name)
				continue
			}
			exp, implements := c.(collectors.Experimental)
			isExp := implements && exp.Experimental()
			if ep.Beta != isExp {
				t.Errorf("%s (Beta=%t): UsedBy collector %q has Experimental()=%t", ep.ID, ep.Beta, name, isExp)
			}
		}
	}
}

// TestLiveContractManagedDevicesSelectMatchesManifest ties the $select queries
// issued by the managed-device collectors to the livecontract manifest and its
// checked Fields.
func TestLiveContractManagedDevicesSelectMatchesManifest(t *testing.T) {
	cases := []struct {
		collectorName string
		endpointID    string
	}{
		{"intune.devices", "managedDevices"},
		{"intune.hardware_inventory", "managedDevicesBeta"},
	}

	for _, tc := range cases {
		t.Run(tc.collectorName, func(t *testing.T) {
			g := &recordingLiveContractGraph{}
			deps := collectors.Deps{
				Graph:  g,
				Logger: slog.New(slog.DiscardHandler),
			}
			var targetName func(context.Context) error
			for _, f := range collectors.All() {
				c := f(deps)
				if c.Name() == tc.collectorName {
					sc := c
					targetName = func(ctx context.Context) error {
						return sc.Collect(ctx, telemetrytest.New().Emitter(), nil)
					}
					break
				}
			}
			if targetName == nil {
				t.Fatalf("collector %q not found in collectors.All()", tc.collectorName)
			}
			if err := targetName(context.Background()); err != nil {
				t.Fatalf("%s Collect: %v", tc.collectorName, err)
			}

			var devicesURL string
			for _, u := range g.urls {
				if strings.Contains(u, "/deviceManagement/managedDevices") {
					devicesURL = u
					break
				}
			}
			if devicesURL == "" {
				t.Fatalf("%s did not request /deviceManagement/managedDevices (urls=%v)", tc.collectorName, g.urls)
			}

			collectorSelect := parseSelectFields(t, devicesURL)
			ep := manifestEndpointByID(t, tc.endpointID)
			manifestSelect := parseSelectFields(t, ep.RequestURL())
			manifestFields := fieldNames(ep.Fields)

			if missing := diffMissing(manifestSelect, collectorSelect); len(missing) > 0 {
				t.Errorf("%s Path $select is missing collector fields %v", tc.endpointID, missing)
			}
			if missing := diffMissing(manifestFields, collectorSelect); len(missing) > 0 {
				t.Errorf("%s Fields is missing collector fields %v", tc.endpointID, missing)
			}
			if !slices.Equal(manifestSelect, manifestFields) {
				t.Errorf("%s $select=%v does not match Fields=%v", tc.endpointID, manifestSelect, manifestFields)
			}
		})
	}
}

// TestLiveContractSignInsMatchesInteractiveMapperCoverage checks that the v1.0
// interactive signIns contract checks every field shared with the beta user
// sign-in contract except signInEventTypes (which v1.0 omits).
func TestLiveContractSignInsMatchesInteractiveMapperCoverage(t *testing.T) {
	interactive := manifestEndpointByID(t, "signIns")
	nonInteractive := manifestEndpointByID(t, "signInsNonInteractive")

	var wantFields []string
	for _, f := range nonInteractive.Fields {
		if f.Name == "signInEventTypes" {
			continue
		}
		wantFields = append(wantFields, f.Name)
	}
	sort.Strings(wantFields)

	gotFields := fieldNames(interactive.Fields)
	if missing := diffMissing(gotFields, wantFields); len(missing) > 0 {
		t.Errorf("signIns Fields missing interactive mapped fields: %v", missing)
	}
	if slices.Contains(gotFields, "signInEventTypes") {
		t.Errorf("signIns (v1.0) must not require signInEventTypes (omitted on v1.0 interactive collection)")
	}
}
