package scalegraph

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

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
				{Key: "sign_in_event_types", Value: &common.AnyValue{Value: &common.AnyValue_ArrayValue{ArrayValue: &common.ArrayValue{Values: []*common.AnyValue{str(slice)}}}}},
			},
		}
	}
	rows := []*logspb.LogRecord{
		row("interactiveUser", "synthetic-interactive"), row("nonInteractiveUser", "synthetic-background"),
		row("interactiveUser", "synthetic-interactive"),
	}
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
	if got.LogRequests != 1 || got.LargestLogRequest != 3 || got.Invalid != 0 || a.Logs != 2 || a.DistinctLogIDs != 1 || b.Logs != 1 || b.DistinctLogIDs != 1 {
		t.Fatalf("wrong decoded receipt: %+v", got)
	}
}
