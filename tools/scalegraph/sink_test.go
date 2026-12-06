package scalegraph

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/graph2otel/internal/telemetry"
)

func TestSinkCountsRealExporterSignIns(t *testing.T) {
	sink := NewSink(0)
	server := httptest.NewServer(sink)
	defer server.Close()
	p, err := telemetry.NewProvider(t.Context(), telemetry.Options{
		ServiceName: "synthetic-scale-test", Protocol: "http", Endpoint: server.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, slice := range []string{"interactiveUser", "nonInteractiveUser", "servicePrincipal", "managedIdentity"} {
		p.Emitter().LogEvent(telemetry.Event{
			Name: "entra.signin", Timestamp: time.Now(),
			Attrs: telemetry.Attrs{"id": "synthetic-" + slice, "sign_in_event_types": []string{slice}},
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	got := sink.Snapshot()
	want := Receipt{Logs: 1, DistinctLogIDs: 1}
	for _, name := range []string{"interactive", "non_interactive", "service_principal", "managed_identity"} {
		if r := got.Collectors["entra.signins."+name]; r != want {
			t.Errorf("%s: got %+v, want %+v", name, r, want)
		}
	}
	if got.LogRequests == 0 || got.Invalid != 0 || len(got.Collectors) != 4 {
		t.Fatalf("real exporter sign-in receipts: %+v", got)
	}
}

func TestSinkCountsDecodedLogsByCollectorAndDistinctID(t *testing.T) {
	s := NewSink(0)
	str := func(s string) *common.AnyValue {
		return &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: s}}
	}
	row := func(slice, id string) *logspb.LogRecord {
		return &logspb.LogRecord{
			EventName: "entra.signin", TimeUnixNano: 1,
			Attributes: []*common.KeyValue{
				{Key: "id", Value: str(id)},
				{Key: "sign_in_event_types", Value: str(slice)},
			},
		}
	}
	rows := []*logspb.LogRecord{
		row("interactiveUser", "synthetic-interactive"), row("nonInteractiveUser", "synthetic-background"),
		row("interactiveUser", "synthetic-interactive"),
		row("interactiveUser,nonInteractiveUser", "ambiguous"), row("interactiveUser", ""),
	}
	untimed := row("interactiveUser", "untimed")
	untimed.TimeUnixNano = 0
	rows = append(rows, untimed)
	scopes := []*logspb.ScopeLogs{{LogRecords: rows}}
	payload, err := proto.Marshal(&logs.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{ScopeLogs: scopes}}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(payload))
	r.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid export rejected with %d", w.Code)
	}
	got := s.Snapshot()
	a, b := got.Collectors["entra.signins.interactive"], got.Collectors["entra.signins.non_interactive"]
	if got.LogRequests != 1 || got.LargestLogRequest != 6 || got.Invalid != 3 || a.Logs != 2 || a.DistinctLogIDs != 1 || b.Logs != 1 || b.DistinctLogIDs != 1 {
		t.Fatalf("wrong decoded receipt: %+v", got)
	}
}
