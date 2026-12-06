package hardwareinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// Use a wire envelope rather than the production batchSubResponse so the
// tests-only patch also drives the old collector's JSON decoder.
type sweepResponse struct {
	ID      string            `json:"id"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

func sweepList(n int) string {
	var b strings.Builder
	b.WriteString(`{"value":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":"device-%d"}`, i)
	}
	b.WriteString(`]}`)
	return b.String()
}

func sweepBatch(req batchRequest, reply func(string) sweepResponse) ([]byte, error) {
	responses := make([]sweepResponse, 0, len(req.Requests))
	for _, sub := range req.Requests {
		path, _, _ := strings.Cut(sub.URL, "?")
		id := path[strings.LastIndexByte(path, '/')+1:]
		response := reply(id)
		response.ID = sub.ID
		responses = append(responses, response)
	}
	slices.Reverse(responses)
	return json.Marshal(map[string][]sweepResponse{"responses": responses})
}

func sweepOK(id string) sweepResponse {
	return sweepResponse{
		Status: http.StatusOK,
		Body:   fmt.Appendf(nil, `{"id":%q,"operatingSystem":"Windows","hardwareInformation":{"manufacturer":"Example","totalStorageSpace":100,"freeStorageSpace":25}}`, id),
	}
}

func TestSweepRetriesOnlyTransientSubResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header string
	}{
		{"429", http.StatusTooManyRequests, ""},
		{"503 without hint", http.StatusServiceUnavailable, ""},
		{"503 with hint", http.StatusServiceUnavailable, "3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempts := map[string]int{}
				list := sweepList(2)
				if tc.header != "" {
					// A duplicate ID from listing must not trigger a second device read.
					list = strings.TrimSuffix(list, `]}`) + `,{"id":"device-0"}]}`
				}
				g := &fakeGraph{bodies: map[string]string{listURL(): list}}
				started := time.Now()
				g.batchReply = func(_ int, req batchRequest) ([]byte, error) {
					return sweepBatch(req, func(id string) sweepResponse {
						attempts[id]++
						if id == "device-1" && attempts[id] == 1 {
							response := sweepResponse{Status: tc.status}
							if tc.header != "" {
								response.Headers = map[string]string{"rEtRy-AfTeR": tc.header}
							}
							return response
						}
						if id == "device-1" && attempts[id] == 2 {
							delay := time.Since(started)
							if tc.header == "3" {
								if delay < 3*time.Second {
									t.Errorf("retry delay = %v, shorter than the server hint", delay)
								}
							} else if delay <= 0 || delay >= 3*time.Second {
								t.Errorf("retry delay = %v, want positive local backoff shorter than the server hint case", delay)
							}
						}
						return sweepOK(id)
					})
				}
				rec := collect(t, g)
				if got := seriesByKey(t, rec, devicesMetricName, semconv.AttrOperatingSystem, semconv.AttrManufacturer); !maps.Equal(got, map[string]float64{"windows|Example": 2}) {
					t.Errorf("device gauge = %v, want two distinct devices after retry", got)
				}
				seen := map[string]int{}
				for _, row := range rec.LogRecords() {
					seen[row.Attrs[semconv.AttrDeviceId]]++
				}
				if !maps.Equal(seen, map[string]int{"device-0": 1, "device-1": 1}) {
					t.Errorf("device twins = %v, want one of each", seen)
				}
				if !maps.Equal(attempts, map[string]int{"device-0": 1, "device-1": 2}) {
					t.Errorf("device requests = %v, want only the transient request retried", attempts)
				}
			})
		})
	}
}

func TestSweepIncompleteClearsGaugesAndSummarisesOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logs, nil))
		g := &fakeGraph{bodies: map[string]string{listURL(): sweepList(22)}}
		g.batchReply = func(_ int, req batchRequest) ([]byte, error) { return sweepBatch(req, sweepOK) }
		c := New(g, logger)
		rec := telemetrytest.New()
		if err := c.Collect(t.Context(), rec.Emitter(), nil); err != nil {
			t.Fatal(err)
		}
		checkSweepGauges(t, rec, true)
		initialLogs := len(rec.LogRecords())
		logs.Reset()

		attempts := map[string]int{}
		g.batchReply = func(_ int, req batchRequest) ([]byte, error) {
			return sweepBatch(req, func(id string) sweepResponse {
				attempts[id]++
				switch id {
				case "device-0":
					return sweepResponse{Status: http.StatusTooManyRequests}
				case "device-1":
					return sweepResponse{Status: http.StatusForbidden}
				case "device-20":
					return sweepResponse{Status: http.StatusServiceUnavailable, Headers: map[string]string{"Retry-After": "3600"}}
				default:
					return sweepOK(id)
				}
			})
		}
		outcomes := recordoutcome.NewRecorder()
		if err := c.Collect(t.Context(), rec.Emitter(), outcomes); err != nil {
			t.Fatal(err)
		}
		checkSweepGauges(t, rec, false)
		if got := len(rec.LogRecords()) - initialLogs; got != 19 {
			t.Errorf("incomplete cycle produced %d twins, want 19 readable devices", got)
		}
		if attempts["device-0"] != 3 || attempts["device-1"] != 1 || attempts["device-20"] != 1 {
			t.Errorf("requests for persistent 429 / permanent 403 / over-budget 503 = %d/%d/%d, want 3/1/1", attempts["device-0"], attempts["device-1"], attempts["device-20"])
		}
		snapshot := outcomes.Snapshot()
		if err := snapshot.Validate(); err != nil {
			t.Error(err)
		}
		if snapshot.Counts.Errored != 3 || snapshot.Counts.Emitted != 19 {
			t.Errorf("outcomes = %+v, want 3 failed and 19 emitted devices", snapshot.Counts)
		}
		var summary struct {
			ThrottledSkipped int `json:"throttled_skipped"`
			Skipped          int `json:"skipped"`
		}
		if err := json.Unmarshal(logs.Bytes(), &summary); err != nil || summary.ThrottledSkipped != 2 || summary.Skipped != 3 {
			t.Errorf("want one cycle summary (2 throttled / 3 skipped), got %s (decode: %v)", &logs, err)
		}
	})
}

func TestSweepCancellationStopsSubRequestRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The fake clock fires this deadline while a server-directed retry waits.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		g := &fakeGraph{bodies: map[string]string{listURL(): sweepList(1)}}
		g.batchReply = func(_ int, req batchRequest) ([]byte, error) {
			return sweepBatch(req, func(string) sweepResponse {
				return sweepResponse{Status: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "3"}}
			})
		}
		rec := telemetrytest.New()
		started := time.Now()
		err := New(g, nil).Collect(ctx, rec.Emitter(), nil)
		if !errors.Is(err, context.DeadlineExceeded) || len(g.batchBodies) != 1 || time.Since(started) != time.Second {
			t.Errorf("Collect = %v after %d batches and %v, want deadline after one batch and 1s", err, len(g.batchBodies), time.Since(started))
		}
		checkSweepGauges(t, rec, false)
	})
}

func TestSweepLargeFleetSkipsAndClearsPreviousSnapshot(t *testing.T) {
	var logs bytes.Buffer
	g := &fakeGraph{bodies: map[string]string{listURL(): sweepList(500)}}
	g.batchReply = func(_ int, req batchRequest) ([]byte, error) { return sweepBatch(req, sweepOK) }
	c := New(g, slog.New(slog.NewJSONHandler(&logs, nil)))
	rec := telemetrytest.New()
	poll := func() {
		t.Helper()
		if err := c.Collect(t.Context(), rec.Emitter(), nil); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	checkSweepGauges(t, rec, true)
	if len(rec.LogRecords()) != 500 {
		t.Fatal("a fleet at the threshold must be collected in full")
	}
	logs.Reset()
	g.batchBodies = nil
	next := listURL() + "&$skiptoken=next"
	g.bodies[listURL()] = strings.TrimSuffix(sweepList(500), "}") + fmt.Sprintf(`,"@odata.nextLink":%q}`, next)
	g.bodies[next] = `{"value":[{"id":"device-500"}]}`
	poll()
	if len(g.batchBodies) != 0 || len(rec.LogRecords()) != 500 {
		t.Errorf("above cap: sent %d batches and emitted %d twins, want zero of either", len(g.batchBodies), len(rec.LogRecords())-500)
	}
	checkSweepGauges(t, rec, false)
	var summary struct {
		FleetSize int `json:"fleet_size"`
		Threshold int `json:"threshold"`
	}
	if err := json.Unmarshal(logs.Bytes(), &summary); err != nil || summary.FleetSize != 501 || summary.Threshold != 500 {
		t.Errorf("want one cap summary with size and threshold, got %s (decode: %v)", &logs, err)
	}

	g.bodies[listURL()] = sweepList(1)
	poll()
	if got := seriesByKey(t, rec, devicesMetricName, semconv.AttrOperatingSystem, semconv.AttrManufacturer); !maps.Equal(got, map[string]float64{"windows|Example": 1}) {
		t.Errorf("after returning below cap: device gauge = %v, want one device", got)
	}
}

func checkSweepGauges(t *testing.T, rec *telemetrytest.Recorder, wantPresent bool) {
	t.Helper()
	for _, name := range []string{devicesMetricName, tpmMetricName, deviceGuardMetricName, storageMetricName} {
		if points := rec.MetricPoints(name); (len(points) > 0) != wantPresent {
			t.Errorf("%s points = %v, want present: %t", name, points, wantPresent)
		}
	}
}
