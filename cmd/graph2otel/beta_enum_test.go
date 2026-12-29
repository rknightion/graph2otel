package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/betaenumtest"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors/entra/gsa"
	"github.com/rknightion/graph2otel/internal/collectors/entra/recommendations"
	"github.com/rknightion/graph2otel/internal/collectors/entra/risk"
	"github.com/rknightion/graph2otel/internal/collectors/entra/riskyagents"
	"github.com/rknightion/graph2otel/internal/collectors/intune/gpoanalytics"
	"github.com/rknightion/graph2otel/internal/collectors/m365/teams"
	"github.com/rknightion/graph2otel/internal/collectors/mdca/clouddiscovery"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

type betaEnumGraph map[string]string

func (g betaEnumGraph) RawGet(_ context.Context, url string) ([]byte, error) {
	body, ok := g[strings.TrimPrefix(url, "https://graph.microsoft.com")]
	if !ok {
		return nil, fmt.Errorf("unexpected fixture request %q", url)
	}
	return []byte(body), nil
}

func (g betaEnumGraph) RawGetWithHeaders(ctx context.Context, url string, _ map[string]string) ([]byte, error) {
	return g.RawGet(ctx, url)
}

func collectBetaEnumFixture(t *testing.T, c collector.SnapshotCollector) *telemetrytest.Recorder {
	t.Helper()
	rec := telemetrytest.New()
	if err := c.Collect(t.Context(), rec.Emitter(), nil); err != nil {
		t.Fatalf("%s Collect: %v", c.Name(), err)
	}
	return rec
}

func checkEnumFindings(t *testing.T, rec *telemetrytest.Recorder, want map[string]float64) {
	t.Helper()
	got := map[string]float64{}
	for _, point := range rec.MetricPoints(wirecheck.MetricUnexpected) {
		got[point.Attrs[semconv.AttrField]] += point.Value
	}
	if !maps.Equal(got, want) {
		t.Errorf("unmapped enum counts = %v, want %v", got, want)
	}
}

func TestCloudDiscoveryAndGPOBetaEnums(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)

	t.Run("cloud_discovery", func(t *testing.T) {
		const streams = "/beta/security/dataDiscovery/cloudAppDiscovery/uploadedStreams"
		graph := betaEnumGraph{
			streams: `{"value":[{"id":"stream"}]}`,
			streams + "/stream/aggregatedAppsDetails(period=duration'P30D')": `{"value":[
				{"id":"app-crm","category":"crm"},
				{"id":"app-mcp","category":"mcpServer"}
			]}`,
		}
		rec := collectBetaEnumFixture(t, clouddiscovery.New(graph, logger))
		checkEnumFindings(t, rec, nil)
		got := map[string]float64{}
		for _, p := range rec.MetricPoints("mdca.cloud_discovery.apps") {
			got[p.Attrs[semconv.AttrCategory]] += p.Value
		}
		if want := map[string]float64{"crm": 1, "mcpServer": 1}; !maps.Equal(got, want) {
			t.Errorf("Cloud Discovery category counts = %v, want %v", got, want)
		}
	})

	t.Run("gpo_ingestion_type", func(t *testing.T) {
		graph := betaEnumGraph{
			"/beta/deviceManagement/groupPolicyMigrationReports": `{"value":[]}`,
			"/beta/deviceManagement/groupPolicyConfigurations":   `{"value":[{"policyConfigurationIngestionType":"unknownFutureValue"}]}`,
		}
		rec := collectBetaEnumFixture(t, gpoanalytics.New(graph, logger))
		checkEnumFindings(t, rec, map[string]float64{semconv.AttrIngestionType: 1})
		points := rec.MetricPoints("intune.gpo.config.count")
		if len(points) != 1 || points[0].Attrs[semconv.AttrIngestionType] != "other" || points[0].Value != 1 {
			t.Errorf("GPO ingestion bucket = %v, want other = 1", points)
		}
	})
}

func TestGraphBetaCollectorEnums(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)

	t.Run("onboarding", func(t *testing.T) {
		for _, tc := range []struct {
			status string
			value  float64
		}{
			{"onboardingErrorOccurred", 2},
			{"offboardingErrorOccurred", 2},
			{"onboardingError", -1},
			{betaenumtest.Sentinel, -1},
		} {
			t.Run(tc.status, func(t *testing.T) {
				graph := betaEnumGraph{
					"/beta/networkAccess/tenantStatus":                fmt.Sprintf(`{"onboardingStatus":%q}`, tc.status),
					"/beta/networkAccess/forwardingProfiles":          `{"value":[]}`,
					"/beta/networkAccess/filteringPolicies":           `{"value":[]}`,
					"/beta/networkAccess/settings/conditionalAccess":  `{}`,
					"/beta/networkAccess/settings/crossTenantAccess":  `{}`,
					"/beta/networkAccess/connectivity/remoteNetworks": `{"value":[]}`,
				}
				rec := collectBetaEnumFixture(t, gsa.New(graph, logger))
				points := rec.MetricPoints("entra.gsa.onboarding_status")
				if len(points) != 1 || points[0].Value != tc.value {
					t.Errorf("onboarding status %q: got %v, want one point with value %v", tc.status, points, tc.value)
				}
			})
		}
	})

	t.Run("recommendations", func(t *testing.T) {
		const path = "/beta/directory/recommendations?$expand=impactedResources"
		valid := betaEnumGraph{path: `{"value":[{"status":"needsMoreAction","priority":"critical","recommendationType":"insiderRiskPolicy"}]}`}
		rec := collectBetaEnumFixture(t, recommendations.New(valid, logger))
		checkEnumFindings(t, rec, nil)
		points := rec.MetricPoints("entra.recommendations.total")
		if len(points) != 1 || points[0].Attrs[semconv.AttrStatus] != "needsMoreAction" ||
			points[0].Attrs[semconv.AttrPriority] != "critical" || points[0].Value != 1 {
			t.Errorf("recommendation bucket = %v, want needsMoreAction/critical = 1", points)
		}

		unknown := betaEnumGraph{path: `{"value":[{"status":"unknownFutureValue","priority":"unknownFutureValue","recommendationType":"unknownFutureValue"}]}`}
		rec = collectBetaEnumFixture(t, recommendations.New(unknown, logger))
		checkEnumFindings(t, rec, map[string]float64{
			semconv.AttrStatus: 1, semconv.AttrPriority: 1, semconv.AttrRecommendation: 1,
		})
	})

	t.Run("risk", func(t *testing.T) {
		const betaPath = "/beta/identityProtection/riskyAgents"
		const v1Path = "/v1.0/identityProtection/riskyServicePrincipals"
		const page = `{"value":[{"riskLevel":"notEvaluated","riskState":"none"}]}`
		rec := collectBetaEnumFixture(t, riskyagents.New(betaEnumGraph{betaPath: page}, logger))
		checkEnumFindings(t, rec, nil)
		points := rec.MetricPoints("entra.risky_agents.total")
		if len(points) != 1 || points[0].Attrs[semconv.AttrRiskLevel] != "notEvaluated" || points[0].Value != 1 {
			t.Errorf("risky agent bucket = %v, want notEvaluated = 1", points)
		}

		rec = collectBetaEnumFixture(t, risk.New(betaEnumGraph{v1Path: page}, nil, logger))
		checkEnumFindings(t, rec, map[string]float64{semconv.AttrRiskLevel: 1})

		const unknownPage = `{"value":[{"riskLevel":"unknownFutureValue","riskState":"none"}]}`
		rec = collectBetaEnumFixture(t, riskyagents.New(betaEnumGraph{betaPath: unknownPage}, logger))
		checkEnumFindings(t, rec, map[string]float64{semconv.AttrRiskLevel: 1})
	})

	t.Run("channels", func(t *testing.T) {
		graph := betaEnumGraph{
			"/v1.0/teams?$select=id,displayName,description,visibility": `{"value":[{"id":"team","visibility":"private"}]}`,
			"/v1.0/teams/team?$select=isArchived,summary":               `{"isArchived":false,"summary":{"ownersCount":1}}`,
			"/beta/teams/team/installedApps?$expand=teamsApp":           `{"value":[]}`,
			"/beta/teams/team/channels":                                 `{"value":[]}`,
		}
		rec := collectBetaEnumFixture(t, teams.New(graph, logger))
		got := map[[2]string]float64{}
		for _, point := range rec.MetricPoints("m365.teams.channels.total") {
			got[[2]string{point.Attrs[semconv.AttrMembershipType], point.Attrs[semconv.AttrIsArchived]}] = point.Value
		}
		want := map[[2]string]float64{}
		for _, value := range betaenumtest.Members(t, "../..", "microsoft.graph.channelMembershipType") {
			if value != betaenumtest.Sentinel {
				want[[2]string{value, "false"}] = 0
				want[[2]string{value, "true"}] = 0
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("empty channel grid = %v, want %v", got, want)
		}
	})
}
