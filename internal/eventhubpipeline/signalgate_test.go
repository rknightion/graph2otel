package eventhubpipeline

import (
	"flag"
	"maps"
	"testing"

	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/signalcapture"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

var updateEventHubSignals = flag.Bool("update", false, "rewrite testdata/signals.json")

// TestSignalGate drives the receive-message parser. The dedicated capture owns
// unrouted hub diagnostics, not the routed collectors' log and metric shapes.
func TestSignalGate(t *testing.T) {
	const tenant = "tenant-capture"
	const metric = "graph2otel.eventhub.unrouted"
	var recorders []*telemetrytest.Recorder
	for _, tc := range []struct {
		reason string
		body   string
		count  float64
	}{
		{"invalid_message", `{"records":null}`, 1},
		{"invalid_record", `{"records":[42]}`, 1},
		{"missing_category", `{"records":[{}]}`, 1},
		{"unselected_category", `{"records":[{"category":"NotSelected"},{"category":"AlsoNotSelected"}]}`, 2},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			recorder := telemetrytest.New()
			recorders = append(recorders, recorder)
			consumer := Consumer{Diagnostics: telemetry.WithTenant(recorder.Emitter(), tenant)}
			consumer.emitMessage([]byte(tc.body), nil)
			points := recorder.MetricPoints(metric)
			if len(points) != 1 {
				t.Fatalf("%s points = %d, want 1", metric, len(points))
			}
			p := points[0]
			wantAttrs := map[string]string{semconv.AttrTenantID: tenant, "reason": tc.reason}
			if p.Kind != "sum" || !p.Monotonic || p.Value != tc.count || !maps.Equal(p.Attrs, wantAttrs) {
				t.Errorf("%s point = %+v, want counter value %v with %v", metric, p, tc.count, wantAttrs)
			}
		})
	}
	if t.Failed() {
		return
	}
	if err := signalcapture.GoldenAt("testdata/signals.json", *updateEventHubSignals, recorders...); err != nil {
		t.Fatal(err)
	}
}
