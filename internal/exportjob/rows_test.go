package exportjob

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry/telemetrytest"
)

// Keep the existing live CSV regression unchanged, against the production
// visitor rather than a second parser.
func parseCSVRows(data []byte) ([]Row, error) {
	rows := []Row{}
	err := visitCSVRows(bytes.NewReader(data), func(row Row) { rows = append(rows, row) })
	return rows, err
}

func TestVisitZIPRowsDecompressedBoundary(t *testing.T) {
	const body = `{"metadata":[[{"omitted":true}]],"VALUES":[{"id":9007199254740993,"enabled":true,"missing":null}]}` + "\n  "
	archive := buildZip(t, "export.json", []byte(body))
	var rows []Row
	if err := visitZIPRows(context.Background(), archive, FormatJSON, int64(len(body)), func(row Row) {
		rows = append(rows, row)
	}); err != nil {
		t.Fatalf("exact-limit export: %v", err)
	}
	if want := []Row{{"id": "9007199254740993", "enabled": "true", "missing": ""}}; !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows = %v, want %v", rows, want)
	}
	if err := visitZIPRows(context.Background(), archive, FormatJSON, int64(len(body)-1), func(Row) {
		t.Fatal("declared oversized entry yielded a row")
	}); !errors.Is(err, ErrDecompressedSize) {
		t.Fatalf("one byte over the cap: %v, want ErrDecompressedSize", err)
	}
}

func TestReportReaderEnforcesActualBytes(t *testing.T) {
	// The budget applies to the sum of reads, even though each read fits.
	r := &reportReader{ctx: context.Background(), src: strings.NewReader("abcdef"), remaining: 5, limit: 5}
	var out bytes.Buffer
	_, err := io.CopyBuffer(struct{ io.Writer }{&out}, r, make([]byte, 2))
	if !errors.Is(err, ErrDecompressedSize) || out.String() != "abcde" {
		t.Fatalf("read %q, error %v; want a prefix with ErrDecompressedSize, not EOF", out.String(), err)
	}
}

func TestRecordErrorReportsDecompressedCapCause(t *testing.T) {
	rec := new(recordoutcome.Recorder)
	RecordError(rec, decompressedSizeError(5))
	if got := rec.Snapshot().Summarize(nil, false); got.Result != recordoutcome.ResultFailure || got.Cause != recordoutcome.CauseDecodeError {
		t.Fatalf("summary = %+v; want failure/decode_error", got)
	}
}

func TestVisitRowsRejectsBadZIPChecksumAfterJSON(t *testing.T) {
	// Alter only padding after valid JSON in a stored entry. A parser that
	// returns as soon as it sees the closing array misses the ZIP failure.
	const body = `[{"id":1,"name":"a"}]` + "\n "
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entry, err := zw.CreateHeader(&zip.FileHeader{Name: "export.json", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	payload := buf.Bytes()
	start := bytes.Index(payload, []byte(body))
	if start < 0 {
		t.Fatal("stored report missing from ZIP")
	}
	payload[start+len(body)-1] = '\t'
	capture := telemetrytest.New()
	_, err = VisitRows(context.Background(), completedZIPClient(payload), Request{ReportName: "DeviceComplianceOrgSummary", Format: FormatJSON}, capture.Emitter(), func(Row) {})
	if !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("err = %v; want ZIP checksum error despite valid JSON", err)
	}
}

func TestVisitRowsRejectsJSONWithMissingClosingBracket(t *testing.T) {
	archive := buildZip(t, "export.json", []byte(`[{"id":1,"name":"a"}`))
	rec := telemetrytest.New()
	var prefix []Row
	n, err := VisitRows(context.Background(), completedZIPClient(archive), Request{ReportName: "DeviceComplianceOrgSummary", Format: FormatJSON}, rec.Emitter(), func(row Row) {
		prefix = append(prefix, row)
	})
	if err == nil || n != 1 || !reflect.DeepEqual(prefix, []Row{{"id": "1", "name": "a"}}) {
		t.Fatalf("rows=%v visited=%d err=%v; want a valid prefix and a parse failure", prefix, n, err)
	}
	if pts := rec.MetricPoints("graph2otel.export.jobs"); len(pts) != 0 {
		t.Fatalf("export jobs = %+v; want no successful job for incomplete JSON", pts)
	}
}
