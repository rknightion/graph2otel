package enrollment

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
	"github.com/rknightion/graph2otel/internal/wirecheck"
)

// fakeGraph maps request URLs to canned page bodies (or errors). Every
// fixture here is a single page; GetAllValues follows @odata.nextLink but
// none of these tests exercise pagination.
type fakeGraph struct {
	bodies map[string]string
	errs   map[string]error
}

func (f *fakeGraph) RawGet(ctx context.Context, url string) ([]byte, error) {
	return f.RawGetWithHeaders(ctx, url, nil)
}

func (f *fakeGraph) RawGetWithHeaders(_ context.Context, url string, _ map[string]string) ([]byte, error) {
	if err, ok := f.errs[url]; ok {
		return nil, err
	}
	return []byte(f.bodies[url]), nil
}

var _ collectors.GraphClient = (*fakeGraph)(nil)

const (
	base           = "https://graph.microsoft.com/v1.0"
	enrollmentsURL = base + "/deviceManagement/deviceEnrollmentConfigurations"
)

func page(itemsJSON string) string {
	return `{"value":[` + itemsJSON + `]}`
}

// sampleConfigs is the VERBATIM value array of
// GET /deviceManagement/deviceEnrollmentConfigurations read as graph2otel-poller
// against the m7kni tenant `[live-measured 2026-07-17, #165]`. The full subtype
// objects are pinned as Graph returned them — including the per-subtype nested
// fields the collector deliberately ignores (androidRestriction, pin* settings,
// limit, ...) — so the wire shape stays honest rather than docs-derived.
//
// It preserves the heterogeneous @odata.type variety Collect buckets on: four
// distinct subtypes (limit, platform_restrictions, windows_hello_for_business,
// esp) plus, load-bearingly, a fifth entry (the default WindowsRestore config)
// that carries NO @odata.type at all — the live proof that configType must
// bucket a MISSING type to "other", not only an unknown non-empty one. The
// tenant exposes only the default configurations, so every entry shares the
// displayName "All users and all devices" and priority/version 0; that is the
// real tenant state, not a fixture simplification. The unknown-non-empty-type
// path someFutureConfigurationType used to cover is retained directly in
// TestConfigTypeBucketsMissingAndUnknownToOther.
const sampleConfigs = `
{
  "@odata.type": "#microsoft.graph.deviceEnrollmentLimitConfiguration",
  "createdDateTime": "0001-01-01T00:00:00Z",
  "description": "This is the default Device Limit Restriction applied with the lowest priority to all users regardless of group membership.",
  "displayName": "All users and all devices",
  "id": "e933bb26-3dff-49f0-a41a-bd722a92f1fb_DefaultLimit",
  "lastModifiedDateTime": "2026-01-17T10:42:02Z",
  "limit": 15,
  "priority": 0,
  "version": 0
},
{
  "@odata.type": "#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration",
  "androidRestriction": {
    "osMaximumVersion": "",
    "osMinimumVersion": "",
    "personalDeviceEnrollmentBlocked": false,
    "platformBlocked": false
  },
  "createdDateTime": "0001-01-01T00:00:00Z",
  "description": "This is the default Device Type Restriction applied with the lowest priority to all users regardless of group membership.",
  "displayName": "All users and all devices",
  "id": "e933bb26-3dff-49f0-a41a-bd722a92f1fb_DefaultPlatformRestrictions",
  "iosRestriction": {
    "osMaximumVersion": "",
    "osMinimumVersion": "",
    "personalDeviceEnrollmentBlocked": false,
    "platformBlocked": false
  },
  "lastModifiedDateTime": "2026-01-17T10:42:02Z",
  "macOSRestriction": {
    "osMaximumVersion": null,
    "osMinimumVersion": null,
    "personalDeviceEnrollmentBlocked": false,
    "platformBlocked": false
  },
  "priority": 0,
  "version": 0,
  "windowsMobileRestriction": {
    "osMaximumVersion": "",
    "osMinimumVersion": "",
    "personalDeviceEnrollmentBlocked": false,
    "platformBlocked": true
  },
  "windowsRestriction": {
    "osMaximumVersion": "",
    "osMinimumVersion": "",
    "personalDeviceEnrollmentBlocked": false,
    "platformBlocked": false
  }
},
{
  "@odata.type": "#microsoft.graph.deviceEnrollmentWindowsHelloForBusinessConfiguration",
  "createdDateTime": "0001-01-01T00:00:00Z",
  "description": "This is the default Windows Hello for Business configuration applied with the lowest priority to all users regardless of group membership.",
  "displayName": "All users and all devices",
  "enhancedBiometricsState": "enabled",
  "id": "e933bb26-3dff-49f0-a41a-bd722a92f1fb_DefaultWindowsHelloForBusiness",
  "lastModifiedDateTime": "2026-01-17T10:42:02Z",
  "pinExpirationInDays": 0,
  "pinLowercaseCharactersUsage": "allowed",
  "pinMaximumLength": 127,
  "pinMinimumLength": 6,
  "pinPreviousBlockCount": 0,
  "pinSpecialCharactersUsage": "allowed",
  "pinUppercaseCharactersUsage": "allowed",
  "priority": 0,
  "remotePassportEnabled": true,
  "securityDeviceRequired": false,
  "state": "enabled",
  "unlockWithBiometricsEnabled": true,
  "version": 0
},
{
  "@odata.type": "#microsoft.graph.windows10EnrollmentCompletionPageConfiguration",
  "allowNonBlockingAppInstallation": false,
  "createdDateTime": "0001-01-01T00:00:00Z",
  "description": "This is the default enrollment status screen configuration applied with the lowest priority to all users and all devices regardless of group membership.",
  "displayName": "All users and all devices",
  "id": "e933bb26-3dff-49f0-a41a-bd722a92f1fb_DefaultWindows10EnrollmentCompletionPageConfiguration",
  "lastModifiedDateTime": "2026-01-17T10:42:02Z",
  "priority": 0,
  "version": 0
},
{
  "createdDateTime": "0001-01-01T00:00:00Z",
  "description": "This is the default Windows Restore configuration applied with the lowest priority to all users and all devices regardless of group membership.",
  "displayName": "All users and all devices",
  "id": "e933bb26-3dff-49f0-a41a-bd722a92f1fb_WindowsRestore",
  "lastModifiedDateTime": "2026-01-17T10:42:02Z",
  "priority": 0,
  "version": 0
}
`

func fixture() map[string]string {
	return map[string]string{enrollmentsURL: page(sampleConfigs)}
}

func TestCollectEmitsCountByConfigType(t *testing.T) {
	g := &fakeGraph{bodies: fixture()}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	got := map[string]float64{}
	for _, p := range rec.MetricPoints(countMetricName) {
		got[p.Attrs["config_type"]] = p.Value
	}
	// Live tenant exposes one instance of each default subtype; the fifth
	// (WindowsRestore) carries no @odata.type and buckets to "other".
	want := map[string]float64{
		"limit":                      1,
		"platform_restrictions":      1,
		"esp":                        1,
		"windows_hello_for_business": 1,
		"other":                      1,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d config_type series, want %d: %v", len(got), len(want), got)
	}
	for typ, v := range want {
		if got[typ] != v {
			t.Errorf("config_type=%s count = %v, want %v", typ, got[typ], v)
		}
	}
}

func TestCollectEmitsPriorityByTypeAndName(t *testing.T) {
	g := &fakeGraph{bodies: fixture()}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	type key struct{ typ, name string }
	got := map[key]float64{}
	for _, p := range rec.MetricPoints(priorityMetricName) {
		got[key{p.Attrs["config_type"], p.Attrs["config_name"]}] = p.Value
	}
	// Every live default config shares the displayName "All users and all
	// devices" and priority 0, so the series are distinguished only by
	// config_type; five distinct config_type values yield five series.
	want := map[key]float64{
		{"limit", "All users and all devices"}:                      0,
		{"platform_restrictions", "All users and all devices"}:      0,
		{"esp", "All users and all devices"}:                        0,
		{"windows_hello_for_business", "All users and all devices"}: 0,
		{"other", "All users and all devices"}:                      0,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d priority series, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("priority[%+v] = %v, want %v", k, got[k], v)
		}
	}
}

func TestCollectEmitsVersionByConfigName(t *testing.T) {
	g := &fakeGraph{bodies: fixture()}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	got := map[string]float64{}
	for _, p := range rec.MetricPoints(versionMetricName) {
		got[p.Attrs["config_name"]] = p.Value
	}
	// The version metric is keyed by config_name ALONE, and every live default
	// config is named "All users and all devices", so all five collapse into a
	// single series (a genuine live aliasing limitation on this tenant, not a
	// fixture artifact). Every default's version is 0.
	want := map[string]float64{
		"All users and all devices": 0,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d version series, want %d: %v", len(got), len(want), got)
	}
	for name, v := range want {
		if got[name] != v {
			t.Errorf("version[%s] = %v, want %v", name, got[name], v)
		}
	}
}

func TestCollectIsResilientToFetchError(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{enrollmentsURL: errors.New("403 Forbidden: missing scope")}}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err == nil {
		t.Error("expected Collect to surface the fetch failure as an error")
	}

	for _, name := range []string{countMetricName, priorityMetricName, versionMetricName} {
		if pts := rec.MetricPoints(name); len(pts) != 0 {
			t.Errorf("metric %s: expected no points when the fetch failed, got %d", name, len(pts))
		}
	}
}

func TestCollectSkipsUnparseableEntryButEmitsTheRest(t *testing.T) {
	bodies := map[string]string{
		enrollmentsURL: page(`
			{"@odata.type":"#microsoft.graph.deviceEnrollmentLimitConfiguration","id":"e1","displayName":"All users","priority":0,"version":1},
			{"priority": "not-a-number"}
		`),
	}
	g := &fakeGraph{bodies: bodies}
	rec := telemetrytest.New()
	outcomes := recordoutcome.NewRecorder()

	// Contract at selfobs.go:274-279 (#1075): runs degraded only by bad records
	// must not return a decode error or count toward collector errors.
	err := New(g, nil).Collect(context.Background(), rec.Emitter(), outcomes)
	if err != nil {
		t.Fatalf("Collect = %v, want nil (contract at selfobs.go:274-279, #1075)", err)
	}

	pts := rec.MetricPoints(countMetricName)
	var total float64
	for _, p := range pts {
		total += p.Value
	}
	if total != 1 {
		t.Errorf("total config count = %v, want 1 (unparseable entry excluded)", total)
	}

	snapshot := outcomes.Snapshot()
	want := recordoutcome.Counts{Fetched: 2, Mapped: 1, Emitted: 1, Errored: 1}
	if snapshot.Counts != want {
		t.Fatalf("counts = %+v, want %+v", snapshot.Counts, want)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	summary := snapshot.Summarize(err, false)
	if summary.Result != recordoutcome.ResultPartial || summary.Cause != recordoutcome.CauseDecodeError {
		t.Fatalf("summary = %+v, want partial/decode_error", summary)
	}
}

// TestSchedulerMalformedEnrollmentRowsDoNotIncrementCollectorErrors drives the
// real enrollment collector through collector.Scheduler with only malformed rows
// and verifies that io.m7kni.exporter.collector.errors has no data points while
// graph2otel.collection.success is 0 (contract at selfobs.go:274-279, #1075).
func TestSchedulerMalformedEnrollmentRowsDoNotIncrementCollectorErrors(t *testing.T) {
	bodies := map[string]string{
		enrollmentsURL: page(`
			{"priority": "not-a-number"},
			{"version": "also-bad"}
		`),
	}
	g := &fakeGraph{bodies: bodies}

	// Build a local SDK reader/emitter instead of telemetrytest.New so scheduler
	// self-observability metrics are not merged into enrollment's signals.json.
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithCardinalityLimit(0))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	lp := sdklog.NewLoggerProvider()
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	emitter := telemetry.NewEmitter(mp.Meter("test"), lp.Logger("test"))

	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := collector.NewRegistry()
	reg.Register(New(g, discardLogger), time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sched := collector.NewScheduler(
		emitter,
		collector.NewMemoryStore(),
		collector.WithStaggerWindow(0),
		collector.WithLogger(discardLogger),
		collector.WithSourceRecordRecorder(func(telemetry.Attribution, uint64) { cancel() }),
	)
	if err := sched.Run(ctx, reg); !errors.Is(err, context.Canceled) {
		t.Fatalf("Scheduler.Run = %v, want context.Canceled after one tick", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("reader.Collect = %v", err)
	}

	var errPoints int
	var successFound bool
	var successVal float64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case collector.MetricCollectorErrors:
				switch d := m.Data.(type) {
				case metricdata.Sum[float64]:
					errPoints += len(d.DataPoints)
				case metricdata.Sum[int64]:
					errPoints += len(d.DataPoints)
				}
			case collector.MetricCollectionSuccess:
				switch d := m.Data.(type) {
				case metricdata.Gauge[float64]:
					for _, dp := range d.DataPoints {
						successFound = true
						successVal = dp.Value
					}
				case metricdata.Gauge[int64]:
					for _, dp := range d.DataPoints {
						successFound = true
						successVal = float64(dp.Value)
					}
				}
			}
		}
	}
	if errPoints != 0 {
		t.Fatalf("%s data points = %d, want 0 for run degraded only by malformed records", collector.MetricCollectorErrors, errPoints)
	}
	if !successFound {
		t.Fatalf("missing %s gauge point", collector.MetricCollectionSuccess)
	}
	if successVal != 0 {
		t.Fatalf("%s = %v, want 0 when all enrollment records are malformed", collector.MetricCollectionSuccess, successVal)
	}
}

func TestNameAndPermissions(t *testing.T) {
	c := New(&fakeGraph{}, nil)
	if c.Name() != "intune.enrollment" {
		t.Errorf("Name = %q, want intune.enrollment", c.Name())
	}
	perms := c.RequiredPermissions()
	if len(perms) != 1 || perms[0] != "DeviceManagementServiceConfig.Read.All" {
		t.Errorf("RequiredPermissions = %v, want [DeviceManagementServiceConfig.Read.All]", perms)
	}
}

// TestConfigTypeBucketsMissingAndUnknownToOther pins both routes into the
// "other" bucket. The live fixture only exercises the missing-@odata.type route
// (its WindowsRestore entry has no @odata.type); this retains the
// unknown-non-empty-type route that the removed someFutureConfigurationType row
// used to cover, so a future Graph subtype degrades to "other" rather than
// failing or being dropped.
func TestConfigTypeBucketsMissingAndUnknownToOther(t *testing.T) {
	cases := map[string]string{
		"missing @odata.type":             "",
		"unknown future @odata.type":      "#microsoft.graph.someFutureConfigurationType",
		"known limit subtype":             "#microsoft.graph.deviceEnrollmentLimitConfiguration",
		"known comanagement subtype":      "#microsoft.graph.deviceComanagementAuthorityConfiguration",
		"known singular platform subtype": "#microsoft.graph.deviceEnrollmentPlatformRestrictionConfiguration",
	}
	want := map[string]string{
		"missing @odata.type":             "other",
		"unknown future @odata.type":      "other",
		"known limit subtype":             "limit",
		"known comanagement subtype":      "comanagement_authority",
		"known singular platform subtype": "platform_restriction",
	}
	for name, odataType := range cases {
		if got := configType(odataType); got != want[name] {
			t.Errorf("configType(%q) = %q, want %q", odataType, got, want[name])
		}
	}
}

// TestNoPerEntitySeries guards the cardinality rule: no metric may carry a
// per-device or per-user identifier as an attribute — only the bounded
// config_type/config_name dimensions (admin-configured object count, not
// tenant device/user count).
// --- wire-assumption watchdog (#233/#234) --------------------------------
//
// configTypeBuckets feeds a METRIC LABEL (config_type) and already buckets
// anything unmapped - including a MISSING @odata.type - to "other" rather
// than dropping it. A Microsoft addition to the enrollment-configuration
// subtype set therefore does not shrink or grow a series, it silently
// reclassifies a config into "other" with nothing saying why.

func findings(rec *telemetrytest.Recorder) map[string]float64 {
	out := map[string]float64{}
	for _, p := range rec.MetricPoints(wirecheck.MetricUnexpected) {
		out[p.Attrs[semconv.AttrKind]+"/"+p.Attrs[semconv.AttrField]] += p.Value
	}
	return out
}

// The live fixture (sampleConfigs) is the steady state: four known subtypes
// plus one config with NO @odata.type at all. A missing value is never a
// finding (an absent field is the normal case across this project's APIs),
// so the live capture must report nothing.
func TestLiveCaptureReportsNothingUnexpected(t *testing.T) {
	g := &fakeGraph{bodies: fixture()}
	rec := telemetrytest.New()
	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got := findings(rec); len(got) != 0 {
		t.Errorf("live capture produced findings %v, want none", got)
	}
}

// TestUnrecognizedConfigTypeIsReportedAndStillBucketed pins both halves at
// once: a genuinely unrecognized (non-empty) @odata.type is announced to
// wirecheck, and the pre-existing "other" bucket fallback
// (TestConfigTypeBucketsMissingAndUnknownToOther) is left untouched.
func TestUnrecognizedConfigTypeIsReportedAndStillBucketed(t *testing.T) {
	bodies := map[string]string{
		enrollmentsURL: page(`
			{"@odata.type":"#microsoft.graph.someFutureConfigurationType","id":"e1","displayName":"Future","priority":0,"version":0}
		`),
	}
	g := &fakeGraph{bodies: bodies}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	got := findings(rec)
	key := wirecheck.KindUnmappedValue + "/" + semconv.AttrConfigType
	if got[key] != 1 {
		t.Errorf("findings[%s] = %v, want 1; all=%v", key, got[key], got)
	}

	pts := rec.MetricPoints(countMetricName)
	if len(pts) != 1 || pts[0].Attrs["config_type"] != "other" {
		t.Errorf("reporting must not change the bucket, got %+v", pts)
	}
}

// TestMissingODataTypeIsNeverReported pins that a config with no @odata.type
// at all (the live WindowsRestore case) does not trip the watchdog: absence
// is the normal case, distinct from a genuinely unrecognized non-empty value.
func TestMissingODataTypeIsNeverReported(t *testing.T) {
	bodies := map[string]string{
		enrollmentsURL: page(`{"id":"e1","displayName":"No Type","priority":0,"version":0}`),
	}
	g := &fakeGraph{bodies: bodies}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got := findings(rec); len(got) != 0 {
		t.Errorf("missing @odata.type produced findings %v, want none", got)
	}
}

// TestWatchedConfigTypesAreDerivedFromTheBucketMap is the anti-drift guard:
// the Enum must be derived from configTypeBuckets itself, never a
// hand-restated list that can fall out of step with it (#234).
func TestWatchedConfigTypesAreDerivedFromTheBucketMap(t *testing.T) {
	if n := len(knownConfigTypes); n != len(configTypeBuckets) {
		t.Errorf("knownConfigTypes has %d members, configTypeBuckets has %d - it must be derived, not restated", n, len(configTypeBuckets))
	}
	for k := range configTypeBuckets {
		if !knownConfigTypes.Has(k) {
			t.Errorf("knownConfigTypes is missing %q, a value this collector maps", k)
		}
	}
}

func TestNoPerEntitySeries(t *testing.T) {
	g := &fakeGraph{bodies: fixture()}
	rec := telemetrytest.New()

	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	allowed := map[string]map[string]bool{
		countMetricName:    {"config_type": true},
		priorityMetricName: {"config_type": true, "config_name": true},
		versionMetricName:  {"config_name": true},
	}
	for name, allowedAttrs := range allowed {
		for _, p := range rec.MetricPoints(name) {
			for k := range p.Attrs {
				if !allowedAttrs[k] {
					t.Errorf("%s series has unexpected attribute %q (possible per-entity leak): %v", name, k, p.Attrs)
				}
			}
		}
	}
}
