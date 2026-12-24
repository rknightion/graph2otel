package admin

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

//go:embed testdata/console_refresh.cjs
var consoleRefreshTest string

func TestConsoleRefreshLifecycle(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed; the console script test runs on the hosted runner")
	}

	s := New(config.AdminConfig{Enabled: true, RefreshInterval: 4 * time.Second}, nil, nil, nil, nil, nil, nil)
	get := func(srv *Server, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, w.Code)
		}
		return w
	}

	tr, reg := runOnceAndTrack(t, "devices", nil)
	avail := availability.NewTracker("tenant-a", []availability.Static{
		{
			Collector: "devices",
			Transport: telemetry.TransportGraph,
			State:     availability.StateStarting,
			Reason:    availability.ReasonNoCompletedRun,
		},
		{
			Collector:           "entra.risk",
			Transport:           telemetry.TransportGraph,
			State:               availability.StateLimited,
			Reason:              availability.ReasonPartialLicense,
			Limitations:         []availability.Limitation{availability.LimitationRiskyUsers},
			MissingCapabilities: []availability.MissingCapability{availability.MissingCapabilityEntraP2},
		},
	})
	avail.Record("devices", recordoutcome.Summary{Result: recordoutcome.ResultEmpty})
	sourceRate, metricRate, logRate, payloadRate := int64(1), int64(1), int64(1), int64(1)
	provider := &fakeCapacityTelemetryStatus{
		fakeTelemetryStatus: fakeTelemetryStatus{
			delivery: telemetry.DeliverySnapshot{
				Metrics: telemetry.DeliverySignal{
					State:           telemetry.DeliveryStateDegraded,
					ExportAttempts:  1200,
					ExportSuccesses: 1100,
					ExportFailures:  100,
					LastSuccessAt:   "2026-07-26T10:00:00Z",
					LastFailureAt:   "2026-07-26T10:01:00Z",
					LastFailureCode: telemetry.DeliveryFailureShutdownFailed,
				},
				Logs: telemetry.DeliverySignal{
					State:           telemetry.DeliveryStateHealthy,
					ExportAttempts:  500,
					ExportSuccesses: 500,
					LastSuccessAt:   "2026-07-26T10:02:00Z",
				},
			},
		},
		volume: []telemetry.VolumeRow{{
			Attribution: telemetry.Attribution{
				TenantID:     "tenant-a",
				Collector:    "devices",
				Transport:    telemetry.TransportGraph,
				TrafficClass: telemetry.TrafficClassSteadyState,
			},
			SourceRecords: 12345,
			MetricPoints:  23456,
			LogPoints:     34567,
		}},
		transport: telemetry.OTLPTransportSnapshot{
			Metrics: telemetry.OTLPTransportSignal{PayloadBytes: 1572864, RetryAttempts: 1200},
			Logs:    telemetry.OTLPTransportSignal{PayloadBytes: 2048, RetryAttempts: 0},
		},
	}
	card := telemetry.NewCardinalityTrackerWithCap(2000)
	for i := range 1500 {
		card.Observe("graph2otel.users.total", telemetry.Attrs{"tenant": string(rune('a'+i%26)) + string(rune('0'+i/26))})
	}
	card.Report(telemetrytest.New().Emitter())
	richCfg := &config.Config{
		Cardinality: config.CardinalityConfig{PerMetricLimit: 2000},
		Cost:        *testCostConfig(2*time.Minute, 5000000, &sourceRate, &metricRate, &logRate, &payloadRate),
	}
	sRich := New(
		config.AdminConfig{Enabled: true, RefreshInterval: 4 * time.Second},
		[]CollectorSource{{TenantID: "tenant-a", Registry: reg, Status: tr, Availability: avail}},
		nil, nil, richCfg, card, provider,
	)
	clk := newStepClock()
	sRich.trend.now = clk.now
	sRich.trend.sample()
	provider.volume[0].SourceRecords = 13345
	provider.volume[0].MetricPoints = 24456
	provider.volume[0].LogPoints = 35567
	provider.transport.Metrics.PayloadBytes = 1573888
	clk.advance(2 * time.Minute)
	sRich.trend.sample()

	input, err := json.Marshal(map[string]any{
		"page":            get(s, "/").Body.String(),
		"status":          json.RawMessage(get(s, "/api/status.json").Body.Bytes()),
		"cardinality":     json.RawMessage(get(s, "/api/cardinality.json").Body.Bytes()),
		"richPage":        get(sRich, "/").Body.String(),
		"richStatus":      json.RawMessage(get(sRich, "/api/status.json").Body.Bytes()),
		"richCardinality": json.RawMessage(get(sRich, "/api/cardinality.json").Body.Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", consoleRefreshTest)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("console script: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}
