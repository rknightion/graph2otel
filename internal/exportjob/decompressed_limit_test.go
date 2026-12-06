package exportjob

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/telemetry/telemetrytest"
)

func completedZIPClient(payload []byte) *Client {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	poster := &fakePoster{
		post: func(context.Context, string, []byte, map[string]string) ([]byte, error) {
			return []byte(`{"id":"job1"}`), nil
		},
		get: func(context.Context, string, map[string]string) ([]byte, error) {
			return []byte(fmt.Sprintf(`{"status":"completed","url":"https://blob.example/sas","expirationDateTime":%q}`, now.Add(time.Hour).Format(time.RFC3339))), nil
		},
	}
	dl := &fakeDownloader{download: func(context.Context, string) ([]byte, error) { return payload, nil }}
	return New(poster, dl, Options{Now: func() time.Time { return now }})
}

func TestExportRejectsOversizedDecompressedZIP(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	entry, err := z.Create("export.json")
	if err != nil {
		t.Fatal(err)
	}
	// A complete, valid report followed by compressible padding. A parser
	// stopping at the closing array without checking the cap would succeed.
	if _, err := io.WriteString(entry, `[{"id":1,"name":"a"}]`); err != nil {
		t.Fatal(err)
	}
	block := strings.Repeat(" ", 64<<10)
	for range (256 << 20) / len(block) {
		if _, err := io.WriteString(entry, block); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	rec := telemetrytest.New()
	rows, err := completedZIPClient(buf.Bytes()).Export(context.Background(), Request{
		ReportName: "DeviceComplianceOrgSummary", Format: FormatJSON,
	}, rec.Emitter())
	if err == nil || !strings.Contains(err.Error(), "decompressed report exceeds maximum size of 268435456 bytes") {
		t.Fatalf("oversized report returned %d rows, error %v; want decompressed size error", len(rows), err)
	}
	if len(rows) != 0 {
		t.Fatalf("oversized report returned %d rows; want none", len(rows))
	}
	jobs := rec.MetricPoints("graph2otel.export.jobs")
	if len(jobs) != 1 || jobs[0].Attrs["result"] != "failed" {
		t.Fatalf("export jobs = %+v; want one failed result", jobs)
	}
}
