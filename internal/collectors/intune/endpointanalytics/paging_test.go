package endpointanalytics

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func addSingleRowPages(bodies map[string]string, baseURL string, pages int, row func(i int) string) {
	pageURL := baseURL
	for i := range pages {
		r := row(i)
		if i+1 == pages {
			bodies[pageURL] = `{"value":[` + r + `]}`
			return
		}
		next := fmt.Sprintf("%s?$skiptoken=page-%d", baseURL, i+1)
		bodies[pageURL] = fmt.Sprintf(`{"value":[%s],"@odata.nextLink":%q}`, r, next)
		pageURL = next
	}
}

func countLogsByEvent(rec *telemetrytest.Recorder, eventName string) int {
	var n int
	for _, l := range rec.LogRecords() {
		if l.EventName == eventName {
			n++
		}
	}
	return n
}

func histogramObservations(rec *telemetrytest.Recorder, metricName string) uint64 {
	var total uint64
	for _, p := range rec.MetricPoints(metricName) {
		total += p.Count
	}
	return total
}

func TestCollectStreamedReadsBeyondThousandPages(t *testing.T) {
	const pages = 1001

	cases := []struct {
		name      string
		url       string
		row       func(i int) string
		eventName string
		check     func(t *testing.T, rec *telemetrytest.Recorder, g *fakeGraph)
	}{
		{
			name: "device scores",
			url:  deviceScoresURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"id":"dev-%d","deviceName":"host-%d","endpointAnalyticsScore":80,"healthStatus":"meetingGoals"}`, i, i)
			},
			eventName: eventDeviceScore,
			check: func(t *testing.T, rec *telemetrytest.Recorder, g *fakeGraph) {
				t.Helper()
				pts := rec.MetricPoints(deviceScoreCountMetric)
				if len(pts) != 1 || pts[0].Value != pages || pts[0].Attrs["health_state"] != "meeting_goals" {
					t.Errorf("device_count = %+v, want single meeting_goals=%d", pts, pages)
				}
				if obs := histogramObservations(rec, deviceScoreMetric); obs != pages {
					t.Errorf("device_score observations = %d, want %d", obs, pages)
				}
				if len(g.batchURLs) != pages {
					t.Errorf("startup-process batch URLs = %d, want %d", len(g.batchURLs), pages)
				}
			},
		},
		{
			name: "startup histories",
			url:  startupURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"deviceId":"dev-%d","startTime":"2026-07-20T10:00:00Z","totalBootTimeInMs":15000,"totalLoginTimeInMs":8000,"restartCategory":"restartWithUpdate"}`, i)
			},
			eventName: eventDeviceStartup,
			check: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				if obs := histogramObservations(rec, bootTimeMetric); obs != pages {
					t.Errorf("boot_time observations = %d, want %d", obs, pages)
				}
				if obs := histogramObservations(rec, loginTimeMetric); obs != pages {
					t.Errorf("login_time observations = %d, want %d", obs, pages)
				}
			},
		},
		{
			name: "app health device performance",
			url:  appHealthDevURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"deviceId":"dev-%d","deviceDisplayName":"host-%d","appCrashCount":1,"crashedAppCount":1,"appHangCount":0,"meanTimeToFailureInMinutes":100,"deviceAppHealthScore":80,"healthStatus":"meetingGoals"}`, i, i)
			},
			eventName: eventDeviceAppHealth,
			check: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				pts := rec.MetricPoints(appHealthDeviceCountMetric)
				if len(pts) != 1 || pts[0].Value != pages || pts[0].Attrs["health_state"] != "meeting_goals" {
					t.Errorf("app_health.device_count = %+v, want single meeting_goals=%d", pts, pages)
				}
			},
		},
		{
			name: "battery health",
			url:  batteryURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"deviceId":"dev-%d","deviceName":"host-%d","deviceBatteryHealthScore":85,"healthStatus":"meetingGoals"}`, i, i)
			},
			eventName: eventBatteryHealth,
			check: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				pts := rec.MetricPoints(batteryDeviceCountMetric)
				if len(pts) != 1 || pts[0].Value != pages || pts[0].Attrs["health_state"] != "meeting_goals" {
					t.Errorf("battery_health.device_count = %+v, want single meeting_goals=%d", pts, pages)
				}
				if obs := histogramObservations(rec, batteryScoreMetric); obs != pages {
					t.Errorf("battery_health_score observations = %d, want %d", obs, pages)
				}
			},
		},
		{
			name: "resource performance",
			url:  resourcePerfURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"deviceId":"dev-%d","deviceName":"host-%d","deviceResourcePerformanceScore":90,"healthStatus":"meetingGoals"}`, i, i)
			},
			eventName: eventResourcePerformance,
			check: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				pts := rec.MetricPoints(resourceDeviceCountMetric)
				if len(pts) != 1 || pts[0].Value != pages || pts[0].Attrs["health_state"] != "meeting_goals" {
					t.Errorf("resource_performance.device_count = %+v, want single meeting_goals=%d", pts, pages)
				}
				if obs := histogramObservations(rec, resourceScoreMetric); obs != pages {
					t.Errorf("resource_performance_score observations = %d, want %d", obs, pages)
				}
			},
		},
		{
			name: "work from anywhere",
			url:  wfaURL,
			row: func(i int) string {
				return fmt.Sprintf(`{"id":"dev-%d","deviceName":"host-%d","upgradeEligibility":"upgraded","healthStatus":"meetingGoals"}`, i, i)
			},
			eventName: eventWorkFromAnywhere,
			check: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				pts := rec.MetricPoints(wfaDeviceCountMetric)
				if len(pts) != 1 || pts[0].Value != pages ||
					pts[0].Attrs["upgrade_eligibility"] != "upgraded" ||
					pts[0].Attrs["health_state"] != "meeting_goals" {
					t.Errorf("work_from_anywhere.device_count = %+v, want single upgraded/meeting_goals=%d", pts, pages)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bodies := allEndpoints(nil)
			addSingleRowPages(bodies, tc.url, pages, tc.row)
			g := &fakeGraph{bodies: bodies}
			rec := telemetrytest.New()
			outcomes := recordoutcome.NewRecorder()

			if err := New(g, nil).Collect(context.Background(), rec.Emitter(), outcomes); err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if got := countLogsByEvent(rec, tc.eventName); got != pages {
				t.Errorf("%s log count = %d, want %d", tc.eventName, got, pages)
			}
			tc.check(t, rec, g)
			if err := outcomes.Snapshot().Validate(); err != nil {
				t.Fatalf("outcomes.Validate() = %v", err)
			}
		})
	}
}

func TestCollectStreamedReadsPageTwoFailureSuppressesGauges(t *testing.T) {
	gone := errors.New("page 2 unavailable")

	cases := []struct {
		name        string
		url         string
		firstRow    string
		gaugeMetric string
		extraCheck  func(t *testing.T, rec *telemetrytest.Recorder, g *fakeGraph)
	}{
		{
			name:        "device scores",
			url:         deviceScoresURL,
			firstRow:    `{"id":"dev-1","deviceName":"host-1","endpointAnalyticsScore":80,"healthStatus":"meetingGoals"}`,
			gaugeMetric: deviceScoreCountMetric,
			extraCheck: func(t *testing.T, _ *telemetrytest.Recorder, g *fakeGraph) {
				t.Helper()
				if len(g.batchURLs) != 0 || len(g.batchSizes) != 0 {
					t.Errorf("device scores page-2 failure triggered startup-process $batch calls: sizes=%v urls=%v", g.batchSizes, g.batchURLs)
				}
			},
		},
		{
			name:        "startup histories",
			url:         startupURL,
			firstRow:    `{"deviceId":"dev-1","startTime":"2026-07-20T10:00:00Z","totalBootTimeInMs":15000,"totalLoginTimeInMs":8000,"restartCategory":"restartWithUpdate"}`,
			gaugeMetric: "",
			extraCheck: func(t *testing.T, rec *telemetrytest.Recorder, _ *fakeGraph) {
				t.Helper()
				// Startup histories emits no gauges, only histograms and twins; verify no
				// unexpected gauge metric appeared beyond the healthy sibling endpoints.
				for _, p := range rec.MetricPoints(bootTimeMetric) {
					if p.Kind == "gauge" {
						t.Errorf("unexpected gauge point for boot time: %+v", p)
					}
				}
			},
		},
		{
			name:        "app health device performance",
			url:         appHealthDevURL,
			firstRow:    `{"deviceId":"dev-1","deviceDisplayName":"host-1","appCrashCount":1,"crashedAppCount":1,"appHangCount":0,"meanTimeToFailureInMinutes":100,"deviceAppHealthScore":80,"healthStatus":"meetingGoals"}`,
			gaugeMetric: appHealthDeviceCountMetric,
		},
		{
			name:        "battery health",
			url:         batteryURL,
			firstRow:    `{"deviceId":"dev-1","deviceName":"host-1","deviceBatteryHealthScore":85,"healthStatus":"meetingGoals"}`,
			gaugeMetric: batteryDeviceCountMetric,
		},
		{
			name:        "resource performance",
			url:         resourcePerfURL,
			firstRow:    `{"deviceId":"dev-1","deviceName":"host-1","deviceResourcePerformanceScore":90,"healthStatus":"meetingGoals"}`,
			gaugeMetric: resourceDeviceCountMetric,
		},
		{
			name:        "work from anywhere",
			url:         wfaURL,
			firstRow:    `{"id":"dev-1","deviceName":"host-1","upgradeEligibility":"upgraded","healthStatus":"meetingGoals"}`,
			gaugeMetric: wfaDeviceCountMetric,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			second := tc.url + "?$skiptoken=page-2"
			bodies := allEndpoints(map[string]string{
				tc.url: fmt.Sprintf(`{"value":[%s],"@odata.nextLink":%q}`, tc.firstRow, second),
			})
			g := &fakeGraph{
				bodies: bodies,
				errs:   map[string]error{second: gone},
			}
			rec := telemetrytest.New()
			outcomes := recordoutcome.NewRecorder()

			err := New(g, nil).Collect(context.Background(), rec.Emitter(), outcomes)
			if !errors.Is(err, gone) {
				t.Fatalf("Collect error = %v, want %v", err, gone)
			}
			if tc.gaugeMetric != "" {
				if pts := rec.MetricPoints(tc.gaugeMetric); len(pts) != 0 {
					t.Errorf("published partial %s gauge on page-2 failure: %+v", tc.gaugeMetric, pts)
				}
			}
			if tc.extraCheck != nil {
				tc.extraCheck(t, rec, g)
			}
			if err := outcomes.Snapshot().Validate(); err != nil {
				t.Fatalf("outcomes.Validate() = %v", err)
			}
		})
	}
}
