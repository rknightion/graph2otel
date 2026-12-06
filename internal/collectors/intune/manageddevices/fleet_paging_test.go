package manageddevices

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func TestCollectSharedFleetBeyondThousandPages(t *testing.T) {
	const pages = 1001
	pageURL := base + "/deviceManagement/managedDevices" + collectors.ManagedDevicesUnionSelect
	g := &fakeGraph{bodies: map[string]string{overviewURL(): `{}`}}
	for i := range pages {
		rows := fmt.Sprintf(`"value":[{"id":"device-%d","operatingSystem":"Windows","complianceState":"compliant"}]`, i)
		if i+1 == pages {
			g.bodies[pageURL] = "{" + rows + "}"
			break
		}
		next := fmt.Sprintf("%s/deviceManagement/managedDevices?$skiptoken=opaque%%2B%d%%3D", base, i+1)
		g.bodies[pageURL] = fmt.Sprintf(`{%s,"@odata.nextLink":%q}`, rows, next)
		pageURL = next
	}

	c := newTestCollector(g)
	c.fleet = collectors.NewCachingFleetFetcher(g, base, time.Hour)
	rec := telemetrytest.New()
	if err := c.Collect(context.Background(), rec.Emitter(), recordoutcome.NewRecorder()); err != nil {
		t.Fatalf("Collect shared fleet: %v", err)
	}
	logs := rec.LogRecords()
	if len(logs) != pages {
		t.Fatalf("emitted %d device logs, want %d", len(logs), pages)
	}
	for i, log := range logs {
		if want := fmt.Sprintf("device-%d", i); log.EventName != eventManagedDevice || log.Attrs[semconv.AttrId] != want {
			t.Fatalf("log %d = %s id=%q, want %s id=%q", i, log.EventName, log.Attrs[semconv.AttrId], eventManagedDevice, want)
		}
	}
	if points := rec.MetricPoints(countMetricName); len(points) != 1 || points[0].Value != pages {
		t.Fatalf("fleet count = %+v, want a single count of %d", points, pages)
	}
}

func TestCollectSharedFleetLaterFailureKeepsLogsNotPartialTotals(t *testing.T) {
	first := base + "/deviceManagement/managedDevices" + collectors.ManagedDevicesUnionSelect
	const second = base + "/deviceManagement/managedDevices?$skiptoken=next"
	gone := errors.New("next page unavailable")
	g := &fakeGraph{
		bodies: map[string]string{
			overviewURL(): `{}`,
			first:         `{"value":[{"id":"device-a","operatingSystem":"Windows"}],"@odata.nextLink":"` + second + `"}`,
		},
		errs: map[string]error{second: gone},
	}
	c := newTestCollector(g)
	c.fleet = collectors.NewCachingFleetFetcher(g, base, time.Hour)
	rec := telemetrytest.New()
	if err := c.Collect(context.Background(), rec.Emitter(), recordoutcome.NewRecorder()); !errors.Is(err, gone) {
		t.Fatalf("Collect error = %v, want the next-page failure", err)
	}
	if logs := rec.LogRecords(); len(logs) != 1 || logs[0].Attrs[semconv.AttrId] != "device-a" {
		t.Fatalf("completed-page device logs = %+v, want device-a", logs)
	}
	if points := rec.MetricPoints(countMetricName); len(points) != 0 {
		t.Fatalf("published partial fleet count: %+v", points)
	}
}
