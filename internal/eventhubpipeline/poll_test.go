package eventhubpipeline

import (
	"encoding/json"
	"log/slog"
	"os"
	"testing"

	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	_ "github.com/rknightion/graph2otel/internal/collectors/defender/emailpostdelivery"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

func TestEventHubPostDeliveryWirecheck(t *testing.T) {
	const name = "defender.email_post_delivery"
	const tenant = "11111111-1111-1111-1111-111111111111"
	logger := slog.New(slog.DiscardHandler)
	routes := make(map[string]blobpipeline.ContainerConfig)
	for _, factory := range collectors.BlobAll() {
		c := factory(collectors.BlobDeps{Logger: logger})
		if c.Name() == name {
			cfg := c.(interface {
				DiagnosticConfig() blobpipeline.ContainerConfig
			}).DiagnosticConfig()
			routes[cfg.DiagnosticCategory()] = cfg
			break
		}
	}
	if len(routes) == 0 {
		t.Fatal("post-delivery diagnostic collector not registered")
	}
	fixture, err := os.ReadFile("../collectors/defender/emailpostdelivery/testdata/post_delivery.json")
	if err != nil {
		t.Fatalf("read post-delivery fixture: %v", err)
	}
	consumer := &Consumer{Routes: routes, Logger: logger, Diagnostics: telemetrytest.New().Emitter()}
	for _, tc := range []struct {
		name        string
		mutate      func(map[string]any)
		kind, field string
	}{
		{name: "unchanged"},
		{"missing join key", func(p map[string]any) { delete(p, "NetworkMessageId") }, wirecheck.KindMissingField, semconv.AttrNetworkMessageId},
		{"numeric report ID", func(p map[string]any) { p["ReportId"] = 123 }, wirecheck.KindInvariant, "string_columns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use one route as partition readers do, but distinct emitters to
			// catch a finding sent to a different caller's emitter.
			t.Parallel()
			var envelope map[string]any
			if err := json.Unmarshal(fixture, &envelope); err != nil {
				t.Fatalf("decode post-delivery fixture: %v", err)
			}
			props, ok := envelope["properties"].(map[string]any)
			if !ok {
				t.Fatal("post-delivery fixture has no properties")
			}
			if tc.mutate != nil {
				tc.mutate(props)
			}
			record, err := json.Marshal(envelope)
			if err != nil {
				t.Fatalf("encode post-delivery envelope: %v", err)
			}
			body := append([]byte(`{"records":[`), record...)
			body = append(body, ']', '}')
			rec := telemetrytest.New()
			consumer.emitMessage(body, map[string]collector.SnapshotRun{
				name: {Emitter: telemetry.WithTenant(rec.Emitter(), tenant), Outcomes: recordoutcome.NewRecorder()},
			})
			logs := rec.LogRecords()
			if len(logs) != 1 || logs[0].EventName != name || logs[0].Attrs[semconv.AttrActionType] != "Redelivery" {
				t.Fatal("post-delivery route did not emit the remediation log")
			}
			points := rec.MetricPoints(wirecheck.MetricUnexpected)
			if tc.kind == "" {
				if len(points) != 0 {
					t.Fatalf("unchanged fixture emitted an unexpected watchdog counter: %v", points)
				}
				return
			}
			if len(points) != 1 {
				t.Fatalf("got %d watchdog counter points, want one for %s/%s", len(points), tc.kind, tc.field)
			}
			p := points[0]
			if p.Kind != "sum" || !p.Monotonic || p.Value != 1 || p.Attrs[telemetry.AttrCollector] != name ||
				p.Attrs[semconv.AttrKind] != tc.kind || p.Attrs[semconv.AttrField] != tc.field || p.Attrs[semconv.AttrTenantID] != tenant {
				t.Errorf("watchdog point = %+v, want one increment attributed to %s for %s/%s", p, name, tc.kind, tc.field)
			}
		})
	}
}
