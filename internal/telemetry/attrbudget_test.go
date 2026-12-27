package telemetry_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// budgeted builds an attribute-budget-guarded emitter over an in-memory recorder.
func budgeted(t *testing.T, budget int) (*telemetrytest.Recorder, telemetry.Emitter) {
	t.Helper()
	rec := telemetrytest.New()
	e := telemetry.WithAttributeBudget(
		rec.Emitter(), budget, "defender.device_event", "tenant-a", telemetry.Transport("blob"),
	)
	return rec, e
}

// recordedBytes measures one captured record's attribute set the way Loki
// measures structured metadata: the sum of every key's and every rendered
// value's length. The Recorder hands back already-rendered values, which is
// exactly what the OTLP exporter puts on the wire.
func recordedBytes(r telemetrytest.LogRecord) int {
	n := 0
	for k, v := range r.Attrs {
		n += len(k) + len(v)
	}
	return n
}

func TestARecordInsideTheBudgetIsPassedThroughUntouched(t *testing.T) {
	// The common case, and the one a too-eager guard would quietly damage.
	rec, e := budgeted(t, 1000)
	attrs := telemetry.Attrs{
		"process_command_line": strings.Repeat("a", 400),
		"device_name":          "laptop-1",
		"port":                 int64(443),
	}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Body: "under", Attrs: attrs})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	if got := records[0].Attrs["process_command_line"]; len(got) != 400 {
		t.Errorf("an in-budget value was clipped: len = %d, want 400", len(got))
	}
	if _, ok := records[0].Attrs[semconv.AttrAttrsTruncated]; ok {
		t.Errorf("an in-budget record was marked truncated")
	}
	if points := rec.MetricPoints("graph2otel.event.attrs_truncated"); len(points) != 0 {
		t.Fatalf("an in-budget record was counted as truncated: %+v", points)
	}
}

func TestAnOversizedRecordIsClippedToFitRatherThanRejected(t *testing.T) {
	// The #419 case. Loki refuses an entry whose structured metadata exceeds
	// 64 KiB, so a record that ships over-budget is lost outright. It must arrive
	// clipped instead — degraded is a record, rejected is not.
	rec, e := budgeted(t, 4000)
	attrs := telemetry.Attrs{
		"additional_fields": strings.Repeat("x", 200_000),
		"device_name":       "laptop-1",
	}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Body: "over", Attrs: attrs})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("an oversized record was dropped: got %d log records, want 1", len(records))
	}
	if got := recordedBytes(records[0]); got > 4000 {
		t.Errorf("clipped record is still %d bytes, want <= 4000 — it would still be rejected", got)
	}
}

func TestClippingKeepsEveryAttributeAndTheSmallOnesWhole(t *testing.T) {
	// "Not a metric label means log twin, never dropped" (#114) applies inside a
	// record too: clipping the one huge value must not cost the twenty small ones
	// that identify the entity.
	rec, e := budgeted(t, 4000)
	attrs := telemetry.Attrs{
		"additional_fields": strings.Repeat("x", 200_000),
		"device_name":       "laptop-1",
		"account_upn":       "user@example.com",
		"remote_ip":         "10.0.0.1",
	}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Attrs: attrs})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	for key, want := range map[string]string{
		"device_name": "laptop-1",
		"account_upn": "user@example.com",
		"remote_ip":   "10.0.0.1",
	} {
		if got := records[0].Attrs[key]; got != want {
			t.Errorf("attr %s = %q, want %q — clipping the big value must not touch the small ones",
				key, got, want)
		}
	}
	if _, ok := records[0].Attrs["additional_fields"]; !ok {
		t.Error("the oversized attribute was removed entirely; it must survive clipped")
	}
}

func TestAClippedRecordSaysSoOnItself(t *testing.T) {
	// A silently shortened value is a lie about the source. The marker is what
	// stops a reader trusting a clipped command line as complete, and the key
	// list is what finally names the offending shape in production.
	rec, e := budgeted(t, 4000)
	attrs := telemetry.Attrs{"additional_fields": strings.Repeat("x", 200_000)}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Attrs: attrs})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	if got := records[0].Attrs[semconv.AttrAttrsTruncated]; got != "true" {
		t.Errorf("%s = %q, want \"true\"", semconv.AttrAttrsTruncated, got)
	}
	if got := records[0].Attrs[semconv.AttrAttrsTruncatedKeys]; !strings.Contains(got, "additional_fields") {
		t.Errorf("%s = %q, want it to name additional_fields", semconv.AttrAttrsTruncatedKeys, got)
	}
	removed, err := strconv.Atoi(records[0].Attrs[semconv.AttrAttrsTruncatedBytes])
	if err != nil {
		t.Fatalf("%s = %q, want an integer: %v",
			semconv.AttrAttrsTruncatedBytes, records[0].Attrs[semconv.AttrAttrsTruncatedBytes], err)
	}
	if removed < 190_000 {
		t.Errorf("%s = %d, want ~196000 — the marker must report the real loss",
			semconv.AttrAttrsTruncatedBytes, removed)
	}
}

func TestAClipIsCountedAndAttributed(t *testing.T) {
	// The loss #419 describes was invisible because nothing counted it. A metric
	// nobody can attribute to a collector is barely better.
	rec, e := budgeted(t, 4000)

	e.LogEvent(telemetry.Event{
		Name:  "defender.device_event",
		Attrs: telemetry.Attrs{"additional_fields": strings.Repeat("x", 200_000)},
	})

	points := rec.MetricPoints("graph2otel.event.attrs_truncated")
	if len(points) != 1 {
		t.Fatalf("a clip was not counted: got %d points, want 1", len(points))
	}
	if points[0].Value != 1 {
		t.Errorf("clip count = %v, want 1", points[0].Value)
	}
	for key, want := range map[string]string{
		telemetry.AttrCollector:     "defender.device_event",
		semconv.AttrTenantID:        "tenant-a",
		semconv.AttrIngestTransport: "blob",
	} {
		if got := points[0].Attrs[key]; got != want {
			t.Errorf("attr %s = %v, want %q", key, got, want)
		}
	}
}

func TestAStampedTransportWinsOverTheCollectorDefaultWhenClipping(t *testing.T) {
	rec, e := budgeted(t, 4000)

	e.LogEvent(telemetry.Event{
		Name: "defender.device_event",
		Attrs: telemetry.Attrs{
			"additional_fields":         strings.Repeat("x", 200_000),
			semconv.AttrIngestTransport: "o365_activity",
		},
	})

	points := rec.MetricPoints("graph2otel.event.attrs_truncated")
	if len(points) != 1 {
		t.Fatalf("got %d points, want 1", len(points))
	}
	if got := points[0].Attrs[semconv.AttrIngestTransport]; got != "o365_activity" {
		t.Errorf("ingest_transport = %v, want o365_activity (the outermost stamp wins)", got)
	}
}

func TestClippingSpreadsAcrossEveryOversizedValue(t *testing.T) {
	// Two 100 KB values in one record: clipping only the larger one still leaves
	// the record over budget. The guard must hold a single ceiling across them.
	rec, e := budgeted(t, 4000)

	e.LogEvent(telemetry.Event{
		Name: "defender.device_event",
		Attrs: telemetry.Attrs{
			"additional_fields": strings.Repeat("x", 100_000),
			"raw_event_data":    strings.Repeat("y", 100_001),
		},
	})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	if got := recordedBytes(records[0]); got > 4000 {
		t.Errorf("record is %d bytes, want <= 4000", got)
	}
	for _, key := range []string{"additional_fields", "raw_event_data"} {
		if records[0].Attrs[key] == "" {
			t.Errorf("attr %s was emptied; both oversized values should survive clipped", key)
		}
	}
}

func TestAListValueIsClippedByElementNotMidElement(t *testing.T) {
	// A []string renders as a comma-joined string, so a byte cut would leave a
	// half-written last element that reads as a real value. Drop whole elements.
	rec, e := budgeted(t, 4000)
	items := make([]string, 500)
	for i := range items {
		items[i] = "urn:action:" + strconv.Itoa(i)
	}

	e.LogEvent(telemetry.Event{
		Name:  "defender.device_event",
		Attrs: telemetry.Attrs{"allowed_actions": items},
	})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	got := records[0].Attrs["allowed_actions"]
	if got == "" {
		t.Fatal("the list attribute was emptied entirely")
	}
	for _, elem := range strings.Split(got, ",") {
		if !strings.HasPrefix(elem, "urn:action:") {
			t.Fatalf("element %q is a partial value: a byte cut landed mid-element", elem)
		}
	}
}

func TestARecordOfManyTinyAttributesStillShipsSomething(t *testing.T) {
	// The pathological shape: the keys alone exceed the budget, so no amount of
	// value clipping fits. Even here the record must reach the backend — losing
	// it is exactly the failure this guard exists to prevent.
	rec, e := budgeted(t, 500)
	attrs := telemetry.Attrs{}
	for i := range 400 {
		attrs["some_reasonably_long_attribute_key_"+strconv.Itoa(i)] = "v"
	}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Attrs: attrs})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("a pathological record was dropped: got %d log records, want 1", len(records))
	}
	if got := recordedBytes(records[0]); got > 500 {
		t.Errorf("record is %d bytes, want <= 500", got)
	}
	if got := records[0].Attrs[semconv.AttrAttrsDropped]; got == "" || got == "0" {
		t.Errorf("%s = %q, want a nonzero count — attributes that had to go must be counted",
			semconv.AttrAttrsDropped, got)
	}
}

func TestAZeroBudgetDisablesTheGuard(t *testing.T) {
	// The escape hatch for a sink with no structured-metadata limit. It must be a
	// real no-op, not a smaller number.
	rec, e := budgeted(t, 0)

	e.LogEvent(telemetry.Event{
		Name:  "defender.device_event",
		Attrs: telemetry.Attrs{"additional_fields": strings.Repeat("x", 200_000)},
	})

	records := rec.LogRecords()
	if len(records) != 1 {
		t.Fatalf("got %d log records, want 1", len(records))
	}
	if got := len(records[0].Attrs["additional_fields"]); got != 200_000 {
		t.Errorf("a zero budget still clipped: len = %d, want 200000", got)
	}
}

func TestTheGuardDoesNotMutateTheCallersAttributes(t *testing.T) {
	// Collectors reuse and inspect the maps they build; clipping in place would
	// change what a collector's own logging and tests see.
	_, e := budgeted(t, 4000)
	attrs := telemetry.Attrs{"additional_fields": strings.Repeat("x", 200_000)}

	e.LogEvent(telemetry.Event{Name: "defender.device_event", Attrs: attrs})

	if got := len(attrs["additional_fields"].(string)); got != 200_000 {
		t.Errorf("caller's attribute was mutated: len = %d, want 200000", got)
	}
}

func TestMetricsPassThroughTheAttributeBudgetUnaffected(t *testing.T) {
	rec, e := budgeted(t, 4000)

	e.Counter("graph2otel.test.counter", semconv.UnitRecords, "desc", 3, nil)
	e.Gauge("graph2otel.test.gauge", semconv.UnitRecords, "desc", 7, nil)

	if points := rec.MetricPoints("graph2otel.test.counter"); len(points) != 1 {
		t.Errorf("counter did not pass through: got %d points", len(points))
	}
	if points := rec.MetricPoints("graph2otel.test.gauge"); len(points) != 1 {
		t.Errorf("gauge did not pass through: got %d points", len(points))
	}
}

func TestTheBudgetLeavesRoomBelowTheMeasuredStructuredMetadataLimit(t *testing.T) {
	// The margin is the whole reason this is not 65536. Loki counts the RESOURCE
	// and scope attributes the SDK stamps as structured metadata too, and the
	// guard never sees them: live-measured on m7kni 2026-08-06, that fixed set
	// (host/os/process/telemetry_sdk/service_version/scope_name/severity/
	// event_name/ingest_transport/tenant_id) runs 627-653 bytes per record. Two
	// more decorators stamp attributes downstream of this guard as well.
	const lokiLimit = 65536
	const measuredOverhead = 653
	if telemetry.MaxAttributeBytes >= lokiLimit-measuredOverhead {
		t.Fatalf("budget %d leaves no room for the measured %d-byte resource overhead below %d",
			telemetry.MaxAttributeBytes, measuredOverhead, lokiLimit)
	}
	if margin := lokiLimit - measuredOverhead - telemetry.MaxAttributeBytes; margin < 2048 {
		t.Fatalf("margin %d is too thin to absorb a longer host name, a new resource attribute, "+
			"or an attribute stamped downstream of this guard", margin)
	}
}

func mustMarshalJSONStrings(t *testing.T, items []string) string {
	t.Helper()
	b, err := json.Marshal(items)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func TestAttributeBudgetClipsExtendedPropertyPairsInLockstep(t *testing.T) {
	t.Run("long values and short names clip to the same pair count", func(t *testing.T) {
		const budget = 3000
		names := make([]string, 30)
		values := make([]string, 30)
		for i := range 30 {
			names[i] = fmt.Sprintf("k%02d", i)
			values[i] = fmt.Sprintf(`{"i":%d,"v":"%s,tail"}`, i, strings.Repeat("x", 200))
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, names),
				semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, values),
				"operation":                        "UserLoggedIn",
			},
		})

		records := rec.LogRecords()
		if len(records) != 1 {
			t.Fatalf("got %d records, want 1", len(records))
		}
		r := records[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		var gotNames, gotValues []string
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyNames]), &gotNames); err != nil {
			t.Fatalf("extended_property_names is not valid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyNames], err)
		}
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyValues]), &gotValues); err != nil {
			t.Fatalf("extended_property_values is not valid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyValues], err)
		}
		if len(gotNames) != len(gotValues) {
			t.Fatalf("length mismatch: names=%d values=%d", len(gotNames), len(gotValues))
		}
		if len(gotNames) == 0 || len(gotNames) >= len(names) {
			t.Fatalf("expected partial prefix kept, got %d of %d", len(gotNames), len(names))
		}
		if !slices.Equal(gotNames, names[:len(gotNames)]) {
			t.Errorf("names = %q, want prefix %q", gotNames, names[:len(gotNames)])
		}
		if !slices.Equal(gotValues, values[:len(gotValues)]) {
			t.Errorf("values do not match original prefix of length %d", len(gotValues))
		}
		truncKeys := strings.Split(r.Attrs[semconv.AttrAttrsTruncatedKeys], ",")
		for _, k := range []string{semconv.AttrExtendedPropertyNames, semconv.AttrExtendedPropertyValues} {
			if !slices.Contains(truncKeys, k) {
				t.Errorf("%s = %q missing %q", semconv.AttrAttrsTruncatedKeys, r.Attrs[semconv.AttrAttrsTruncatedKeys], k)
			}
		}
	})

	t.Run("long names and short values clip to the same pair count", func(t *testing.T) {
		const budget = 3000
		names := make([]string, 30)
		values := make([]string, 30)
		for i := range 30 {
			names[i] = fmt.Sprintf("long_name_%02d_%s", i, strings.Repeat("n", 200))
			values[i] = fmt.Sprintf("v%02d", i)
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, names),
				semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, values),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		var gotNames, gotValues []string
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyNames]), &gotNames); err != nil {
			t.Fatalf("extended_property_names invalid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyNames], err)
		}
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyValues]), &gotValues); err != nil {
			t.Fatalf("extended_property_values invalid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyValues], err)
		}
		if len(gotNames) != len(gotValues) || len(gotNames) == 0 || len(gotNames) >= len(names) {
			t.Fatalf("got names=%d values=%d, want equal partial prefix", len(gotNames), len(gotValues))
		}
		if !slices.Equal(gotNames, names[:len(gotNames)]) || !slices.Equal(gotValues, values[:len(gotValues)]) {
			t.Errorf("kept pairs do not match original prefix of length %d", len(gotNames))
		}
	})

	t.Run("first pair exceeding ceiling yields empty JSON arrays on both sides", func(t *testing.T) {
		const budget = 2500
		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, []string{"huge", "small"}),
				semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, []string{strings.Repeat("x", 5000), "ok"}),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		if r.Attrs[semconv.AttrExtendedPropertyNames] != "[]" || r.Attrs[semconv.AttrExtendedPropertyValues] != "[]" {
			t.Errorf("got names=%q values=%q, want both \"[]\"",
				r.Attrs[semconv.AttrExtendedPropertyNames], r.Attrs[semconv.AttrExtendedPropertyValues])
		}
	})

	t.Run("both sides exceeding ceiling clip to the tighter side", func(t *testing.T) {
		// Total bytes ~2077 > budget 2000 -> reserve 1000 -> clip budget 1000 ->
		// value budget ~953 -> ceiling ~476. Both names (~815) and values (~1215)
		// exceed ceiling: names fits 1 element (6 B), values fits 2 elements (409 B),
		// so lockstep clipping must keep 1 pair.
		const budget = 2000
		names := []string{"n0", strings.Repeat("a", 800), "n2"}
		values := []string{strings.Repeat("b", 400), "v1", strings.Repeat("c", 800)}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, names),
				semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, values),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		var gotNames, gotValues []string
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyNames]), &gotNames); err != nil {
			t.Fatalf("extended_property_names invalid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyNames], err)
		}
		if err := json.Unmarshal([]byte(r.Attrs[semconv.AttrExtendedPropertyValues]), &gotValues); err != nil {
			t.Fatalf("extended_property_values invalid JSON: %q (%v)", r.Attrs[semconv.AttrExtendedPropertyValues], err)
		}
		if len(gotNames) != len(gotValues) || len(gotNames) != 1 {
			t.Fatalf("got names=%q values=%q, want 1 aligned pair", gotNames, gotValues)
		}
		if gotNames[0] != names[0] || gotValues[0] != values[0] {
			t.Errorf("got (%q, %q), want (%q, %q)", gotNames[0], gotValues[0], names[0], values[0])
		}
	})

	t.Run("ceiling below two bytes empties both sides cleanly within budget", func(t *testing.T) {
		// Budget 100 -> reserve 50 -> clip budget 50.
		// Keys extended_property_names (23) + extended_property_values (24) = 47 bytes,
		// total input > 100 so clipping triggers; 50 - 47 = 3 bytes left for values ->
		// ceiling is 1 (< len("[]")).
		const budget = 100
		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, []string{"k1", strings.Repeat("k", 40)}),
				semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, []string{"v1", strings.Repeat("v", 40)}),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		if r.Attrs[semconv.AttrExtendedPropertyNames] != "" || r.Attrs[semconv.AttrExtendedPropertyValues] != "" {
			t.Errorf("got names=%q values=%q, want both empty strings when ceiling < 2",
				r.Attrs[semconv.AttrExtendedPropertyNames], r.Attrs[semconv.AttrExtendedPropertyValues])
		}
	})

	t.Run("pathological key budget never emits only one half of the pair", func(t *testing.T) {
		// Budget 300 -> reserve 150 -> clip budget 150.
		// Fill with short keys so remaining key budget fits extended_property_names (23)
		// but not extended_property_values (24).
		const budget = 300
		attrs := telemetry.Attrs{
			semconv.AttrExtendedPropertyNames:  mustMarshalJSONStrings(t, []string{"k1"}),
			semconv.AttrExtendedPropertyValues: mustMarshalJSONStrings(t, []string{"v1"}),
		}
		// 14 keys of length 9 = 126 bytes; 126 + 23 = 149 <= 150, 149 + 24 = 173 > 150.
		for i := range 14 {
			attrs[fmt.Sprintf("short_%03d", i)] = "x"
		}
		// Add extra keys so keyBytes > 150 triggers the pathological branch.
		for i := range 10 {
			attrs[fmt.Sprintf("very_long_attribute_key_%03d", i)] = "x"
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{Name: "m365.audit", Attrs: attrs})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		_, hasNames := r.Attrs[semconv.AttrExtendedPropertyNames]
		_, hasValues := r.Attrs[semconv.AttrExtendedPropertyValues]
		if hasNames != hasValues {
			t.Fatalf("pathological clip emitted asymmetric pair: hasNames=%v (%q) hasValues=%v (%q)",
				hasNames, r.Attrs[semconv.AttrExtendedPropertyNames],
				hasValues, r.Attrs[semconv.AttrExtendedPropertyValues])
		}
	})
}

func TestAttributeBudgetClipsDLPParallelGroupsInLockstep(t *testing.T) {
	decodeGroup := func(t *testing.T, attrs map[string]string, keys []string) [][]string {
		t.Helper()
		out := make([][]string, len(keys))
		for i, k := range keys {
			var vals []string
			if err := json.Unmarshal([]byte(attrs[k]), &vals); err != nil {
				t.Fatalf("%s is not valid JSON: %q (%v)", k, attrs[k], err)
			}
			out[i] = vals
		}
		for i := 1; i < len(out); i++ {
			if len(out[i]) != len(out[0]) {
				t.Fatalf("group %v length mismatch: %s=%d vs %s=%d",
					keys, keys[0], len(out[0]), keys[i], len(out[i]))
			}
		}
		return out
	}

	policyKeys := []string{semconv.AttrDlpPolicyNames, semconv.AttrDlpPolicyIds}
	sitKeys := []string{
		semconv.AttrDlpSensitiveTypeNames,
		semconv.AttrDlpSensitiveTypeIds,
		semconv.AttrDlpMatchConfidences,
		semconv.AttrDlpMatchCounts,
	}

	t.Run("2-key DLP policy group clips long names and short IDs in lockstep", func(t *testing.T) {
		const budget = 3000
		names := make([]string, 30)
		ids := make([]string, 30)
		for i := range 30 {
			names[i] = fmt.Sprintf("Policy %02d, Region, %s", i, strings.Repeat("p", 200))
			ids[i] = fmt.Sprintf("pol-%02d", i)
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrDlpPolicyNames: mustMarshalJSONStrings(t, names),
				semconv.AttrDlpPolicyIds:   mustMarshalJSONStrings(t, ids),
				"operation":                "DLPRuleMatch",
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		got := decodeGroup(t, r.Attrs, policyKeys)
		n := len(got[0])
		if n == 0 || n >= len(names) {
			t.Fatalf("expected partial prefix kept, got %d of %d", n, len(names))
		}
		if !slices.Equal(got[0], names[:n]) || !slices.Equal(got[1], ids[:n]) {
			t.Errorf("kept policy pair prefix of length %d does not match input", n)
		}
		truncKeys := strings.Split(r.Attrs[semconv.AttrAttrsTruncatedKeys], ",")
		for _, k := range policyKeys {
			if !slices.Contains(truncKeys, k) {
				t.Errorf("%s = %q missing %q", semconv.AttrAttrsTruncatedKeys, r.Attrs[semconv.AttrAttrsTruncatedKeys], k)
			}
		}
	})

	t.Run("2-key DLP policy group pathological key budget never emits only one key", func(t *testing.T) {
		// Budget 300 -> reserve 150 -> clip budget 150.
		// dlp_policy_ids (14) < dlp_policy_names (16): 15 keys of length 9 = 135 B,
		// so 135 + 14 = 149 <= 150 fits dlp_policy_ids while 149 + 16 = 165 > 150 drops dlp_policy_names.
		const budget = 300
		attrs := telemetry.Attrs{
			semconv.AttrDlpPolicyNames: mustMarshalJSONStrings(t, []string{"Policy A"}),
			semconv.AttrDlpPolicyIds:   mustMarshalJSONStrings(t, []string{"pol-a"}),
		}
		for i := range 15 {
			attrs[fmt.Sprintf("short_%03d", i)] = "x"
		}
		for i := range 10 {
			attrs[fmt.Sprintf("very_long_attribute_key_%03d", i)] = "x"
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{Name: "m365.audit", Attrs: attrs})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		_, hasNames := r.Attrs[semconv.AttrDlpPolicyNames]
		_, hasIDs := r.Attrs[semconv.AttrDlpPolicyIds]
		if hasNames != hasIDs {
			t.Fatalf("pathological clip emitted asymmetric DLP policy group: hasNames=%v (%q) hasIDs=%v (%q)",
				hasNames, r.Attrs[semconv.AttrDlpPolicyNames],
				hasIDs, r.Attrs[semconv.AttrDlpPolicyIds])
		}
	})

	t.Run("4-key DLP sensitive type group clips all four arrays in lockstep", func(t *testing.T) {
		const budget = 3000
		names := make([]string, 30)
		ids := make([]string, 30)
		confs := make([]string, 30)
		counts := make([]string, 30)
		for i := range 30 {
			names[i] = fmt.Sprintf("SIT %02d, High, %s", i, strings.Repeat("s", 200))
			ids[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
			confs[i] = strconv.Itoa(70 + (i % 30))
			counts[i] = strconv.Itoa(i + 1)
		}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrDlpSensitiveTypeNames: mustMarshalJSONStrings(t, names),
				semconv.AttrDlpSensitiveTypeIds:   mustMarshalJSONStrings(t, ids),
				semconv.AttrDlpMatchConfidences:   mustMarshalJSONStrings(t, confs),
				semconv.AttrDlpMatchCounts:        mustMarshalJSONStrings(t, counts),
				"operation":                       "DLPRuleMatch",
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		got := decodeGroup(t, r.Attrs, sitKeys)
		n := len(got[0])
		if n == 0 || n >= len(names) {
			t.Fatalf("expected partial prefix kept, got %d of %d", n, len(names))
		}
		if !slices.Equal(got[0], names[:n]) ||
			!slices.Equal(got[1], ids[:n]) ||
			!slices.Equal(got[2], confs[:n]) ||
			!slices.Equal(got[3], counts[:n]) {
			t.Errorf("kept 4-tuple prefix of length %d does not match original prefix", n)
		}
		truncKeys := strings.Split(r.Attrs[semconv.AttrAttrsTruncatedKeys], ",")
		for _, k := range sitKeys {
			if !slices.Contains(truncKeys, k) {
				t.Errorf("%s = %q missing %q", semconv.AttrAttrsTruncatedKeys, r.Attrs[semconv.AttrAttrsTruncatedKeys], k)
			}
		}
	})

	t.Run("4-key DLP sensitive type group clips to the tightest side when multiple exceed ceiling", func(t *testing.T) {
		// Total bytes ~2296 > budget 2000 -> reserve 1000 -> clip budget 1000 ->
		// value budget 917 -> ceiling 444. names fits 1 element, ids fits 2 elements,
		// confidences and counts fit all 3 -> lockstep clipping must keep 1 tuple.
		const budget = 2000
		names := []string{"sit0", strings.Repeat("a", 900), "sit2"}
		ids := []string{strings.Repeat("b", 350), "id1", strings.Repeat("c", 900)}
		confs := []string{"85", "75", "65"}
		counts := []string{"1", "2", "3"}

		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrDlpSensitiveTypeNames: mustMarshalJSONStrings(t, names),
				semconv.AttrDlpSensitiveTypeIds:   mustMarshalJSONStrings(t, ids),
				semconv.AttrDlpMatchConfidences:   mustMarshalJSONStrings(t, confs),
				semconv.AttrDlpMatchCounts:        mustMarshalJSONStrings(t, counts),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		got := decodeGroup(t, r.Attrs, sitKeys)
		if len(got[0]) != 1 {
			t.Fatalf("got %d tuples (%q), want 1 aligned tuple", len(got[0]), got)
		}
		if got[0][0] != names[0] || got[1][0] != ids[0] || got[2][0] != confs[0] || got[3][0] != counts[0] {
			t.Errorf("got tuple (%q, %q, %q, %q), want (%q, %q, %q, %q)",
				got[0][0], got[1][0], got[2][0], got[3][0],
				names[0], ids[0], confs[0], counts[0])
		}
	})

	t.Run("4-key DLP sensitive type group first entry exceeding ceiling yields empty JSON arrays", func(t *testing.T) {
		const budget = 2500
		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrDlpSensitiveTypeNames: mustMarshalJSONStrings(t, []string{strings.Repeat("x", 5000), "small"}),
				semconv.AttrDlpSensitiveTypeIds:   mustMarshalJSONStrings(t, []string{"sit-0", "sit-1"}),
				semconv.AttrDlpMatchConfidences:   mustMarshalJSONStrings(t, []string{"85", "75"}),
				semconv.AttrDlpMatchCounts:        mustMarshalJSONStrings(t, []string{"1", "2"}),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		for _, k := range sitKeys {
			if r.Attrs[k] != "[]" {
				t.Errorf("%s = %q, want \"[]\"", k, r.Attrs[k])
			}
		}
	})

	t.Run("4-key DLP sensitive type group ceiling below two bytes empties all four cleanly", func(t *testing.T) {
		// Keys total 83 bytes (16 + 21 + 22 + 24).
		// Budget 174 -> reserve 87 -> clip budget 87 -> 4 bytes left -> ceiling 1 (< len("[]")).
		const budget = 174
		rec, e := budgeted(t, budget)
		e.LogEvent(telemetry.Event{
			Name: "m365.audit",
			Attrs: telemetry.Attrs{
				semconv.AttrDlpSensitiveTypeNames: mustMarshalJSONStrings(t, []string{"n1", strings.Repeat("n", 40)}),
				semconv.AttrDlpSensitiveTypeIds:   mustMarshalJSONStrings(t, []string{"i1", strings.Repeat("i", 40)}),
				semconv.AttrDlpMatchConfidences:   mustMarshalJSONStrings(t, []string{"85", "75"}),
				semconv.AttrDlpMatchCounts:        mustMarshalJSONStrings(t, []string{"1", "2"}),
			},
		})

		r := rec.LogRecords()[0]
		if got := recordedBytes(r); got > budget {
			t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
		}
		for _, k := range sitKeys {
			if r.Attrs[k] != "" {
				t.Errorf("%s = %q, want empty string when ceiling < 2", k, r.Attrs[k])
			}
		}
	})

	t.Run("4-key DLP sensitive type group pathological key budget never emits asymmetric subset", func(t *testing.T) {
		// Keys sorted by length: dlp_match_counts (16), dlp_match_confidences (21),
		// dlp_sensitive_type_ids (22), dlp_sensitive_type_names (24).
		// Budget 300 -> reserve 150 -> clip budget 150.
		// Using 10-byte filler keys ("shortk_000"):
		//   13 fillers = 130 B (rem 20 -> 1 of 4 fits)
		//   11 fillers = 110 B (rem 40 -> 2 of 4 fit)
		//    9 fillers =  90 B (rem 60 -> 3 of 4 fit)
		for _, tc := range []struct {
			name        string
			fillerCount int
		}{
			{name: "1 of 4 fits", fillerCount: 13},
			{name: "2 of 4 fit", fillerCount: 11},
			{name: "3 of 4 fit", fillerCount: 9},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const budget = 300
				attrs := telemetry.Attrs{
					semconv.AttrDlpSensitiveTypeNames: mustMarshalJSONStrings(t, []string{"SIT A"}),
					semconv.AttrDlpSensitiveTypeIds:   mustMarshalJSONStrings(t, []string{"sit-a"}),
					semconv.AttrDlpMatchConfidences:   mustMarshalJSONStrings(t, []string{"85"}),
					semconv.AttrDlpMatchCounts:        mustMarshalJSONStrings(t, []string{"1"}),
				}
				for i := range tc.fillerCount {
					attrs[fmt.Sprintf("shortk_%03d", i)] = "x"
				}
				for i := range 10 {
					attrs[fmt.Sprintf("very_long_attribute_key_%03d", i)] = "x"
				}

				rec, e := budgeted(t, budget)
				e.LogEvent(telemetry.Event{Name: "m365.audit", Attrs: attrs})

				r := rec.LogRecords()[0]
				if got := recordedBytes(r); got > budget {
					t.Errorf("clipped record is %d bytes, want <= %d", got, budget)
				}
				presentCount := 0
				for _, k := range sitKeys {
					if _, ok := r.Attrs[k]; ok {
						presentCount++
					}
				}
				if presentCount != 0 && presentCount != len(sitKeys) {
					t.Fatalf("pathological clip emitted %d of %d DLP sensitive type keys (must be 0 or all %d)",
						presentCount, len(sitKeys), len(sitKeys))
				}
			})
		}
	})
}
