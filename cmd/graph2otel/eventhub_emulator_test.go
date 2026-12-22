//go:build eventhub_emulator

package main

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azeventhubs/v2"
	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/eventhubpipeline"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func TestAzureEventHubEmulatorCapturedDiagnosticsRestart(t *testing.T) {
	const tenant = "fixture-tenant"
	const hub = "diagnostics"
	host := os.Getenv("G2O_TEST_EVENTHUB_EMULATOR")
	ip, port, err := net.SplitHostPort(host)
	if err != nil || ip != "127.0.0.1" || port == "" {
		t.Fatal("G2O_TEST_EVENTHUB_EMULATOR must be 127.0.0.1:<mapped port>; use the disposable emulator")
	}
	// This public constant is the emulator's documented dummy SAS value. The
	// transport and the endpoint check above keep it off all external services.
	connection := "Endpoint=sb://" + host + ";SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;"
	file := filepath.Join(t.TempDir(), "connection")
	if err := os.WriteFile(file, []byte(connection+"EntityPath="+hub+"\n"), 0o600); err != nil {
		t.Fatal("write emulator connection file")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	producer, err := azeventhubs.NewProducerClientFromConnectionString(connection, hub, nil)
	if err != nil {
		t.Fatal("construct emulator producer")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := producer.Close(ctx); err != nil {
			t.Error("close emulator producer")
		}
	})
	publish := func(partition string, records ...map[string]any) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"records": records})
		if err != nil {
			t.Fatal("encode fixture envelope batch")
		}
		batch, err := producer.NewEventDataBatch(ctx, &azeventhubs.EventDataBatchOptions{PartitionID: &partition})
		if err != nil {
			t.Fatal("cannot create batch for emulator partition")
		}
		if err := batch.AddEventData(&azeventhubs.EventData{Body: body}, nil); err != nil {
			t.Fatal("add fixture batch to AMQP message")
		}
		if err := producer.SendEventDataBatch(ctx, batch, nil); err != nil {
			t.Fatal("send fixture batch to emulator")
		}
	}

	audit := func(id string) map[string]any {
		rec := diagnosticFixture(t, "entra/directoryaudits/blob_test.go", "blobAuditRecord")
		rec["properties"].(map[string]any)["id"] = id
		return rec
	}
	signin := diagnosticFixture(t, "entra/signins/blob_test.go", "realBlobFailure")
	signin["properties"].(map[string]any)["id"] = "test-signin"
	badClock := diagnosticFixture(t, "entra/signins/blob_test.go", "realBlobFailure")
	badClock["properties"].(map[string]any)["createdDateTime"] = "not a time"
	publish("0", audit("partition-zero-first"), signin, badClock)
	// Send a second message to one partition only. A shared cursor works by
	// accident if both partitions advance by exactly the same amount.
	publish("0", audit("partition-zero-second"))
	publish("1", audit("partition-one-first"))

	stateDir := t.TempDir()
	routes := map[string]blobpipeline.ContainerConfig{}
	for _, factory := range collectors.BlobAll() {
		candidate := factory(collectors.BlobDeps{TenantID: tenant})
		if candidate.Name() == "entra.directory_audits" || candidate.Name() == "entra.signins.microsoft_service_principal" {
			spec := candidate.(interface {
				DiagnosticConfig() blobpipeline.ContainerConfig
			}).DiagnosticConfig()
			spec.CollectorName = candidate.Name()
			routes[spec.DiagnosticCategory()] = spec
		}
	}
	poll := func(cycle context.Context, stop context.CancelFunc) (*telemetrytest.Recorder, error) {
		t.Helper()
		r := telemetrytest.New()
		e := telemetry.WithTenant(r.Emitter(), tenant)
		reader := eventhubpipeline.Consumer{
			Hub:      eventhubpipeline.Hub{Namespace: host, Name: hub, ConsumerGroup: "graph2otel-test", ConnectionStringFile: file},
			TenantID: tenant, Routes: routes, Store: checkpoint.NewStore(stateDir), Diagnostics: e,
			Logger: eventHubTestLogger(),
		}
		runs := map[string]collector.SnapshotRun{}
		for _, route := range routes {
			var runEmitter telemetry.Emitter = e
			if stop != nil {
				runEmitter = stopAfterEvent{Emitter: e, stop: stop}
			}
			runs[route.CollectorName] = collector.SnapshotRun{Emitter: runEmitter, Outcomes: recordoutcome.NewRecorder()}
		}
		return r, reader.Poll(cycle, runs)
	}

	auditTime := "2026-07-18T10:55:48.828746Z"
	signinTime := "2026-07-16T15:31:34.1881867Z"
	first, err := poll(ctx, nil)
	if err != nil {
		t.Fatalf("first poll: %v", err)
	}
	requireHubLogs(t, first, tenant, map[string][2]string{
		"partition-zero-first":  {"entra.directory_audit", auditTime},
		"partition-zero-second": {"entra.directory_audit", auditTime},
		"partition-one-first":   {"entra.directory_audit", auditTime},
		"test-signin":           {"entra.signin", signinTime},
	})
	dropped := first.MetricPoints("graph2otel.eventhub.records_dropped")
	if len(dropped) != 1 || dropped[0].Value != 1 || dropped[0].Attrs["io.m7kni.exporter.collector.name"] != "entra.signins.microsoft_service_principal" {
		t.Fatal("the invalid sign-in clock was not counted once against its collector")
	}

	publish("1", audit("partition-one-next"))
	cleanRestart, err := poll(ctx, nil)
	if err != nil {
		t.Fatalf("clean restart: %v", err)
	}
	requireHubLogs(t, cleanRestart, tenant, map[string][2]string{"partition-one-next": {"entra.directory_audit", auditTime}})

	publish("0", audit("partition-zero-interrupted"))
	interrupted, stop := context.WithCancel(ctx)
	defer stop()
	during, err := poll(interrupted, stop)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the interruption did not stop the cursor write: %v", err)
	}
	interruptedWant := map[string][2]string{"partition-zero-interrupted": {"entra.directory_audit", auditTime}}
	requireHubLogs(t, during, tenant, interruptedWant)
	after, err := poll(ctx, nil)
	if err != nil {
		t.Fatalf("interrupted restart: %v", err)
	}
	requireHubLogs(t, after, tenant, interruptedWant)
	idled, err := poll(ctx, nil)
	if err != nil {
		t.Fatalf("idle restart: %v", err)
	}
	requireHubLogs(t, idled, tenant, nil)
}

type stopAfterEvent struct {
	telemetry.Emitter
	stop context.CancelFunc
}

func (e stopAfterEvent) LogEvent(ev telemetry.Event) {
	e.Emitter.LogEvent(ev)
	e.stop()
}

func requireHubLogs(t *testing.T, rec *telemetrytest.Recorder, tenant string, want map[string][2]string) {
	t.Helper()
	logs := rec.LogRecords()
	if len(logs) != len(want) {
		t.Fatalf("emitted %d logs, want %d (duplicate or lost message)", len(logs), len(want))
	}
	seen := map[string]bool{}
	for _, entry := range logs {
		key := entry.Attrs["id"]
		expected, ok := want[key]
		if !ok || seen[key] || entry.EventName != expected[0] || entry.Timestamp.UTC().Format(time.RFC3339Nano) != expected[1] ||
			entry.Attrs["ingest_transport"] != "eventhub" || entry.Attrs["tenant_id"] != tenant {
			t.Fatal("unexpected diagnostic record identity, event name, time, tenant or transport")
		}
		seen[key] = true
	}
}

// Read the checked-in live-sample constant from the blob test instead of
// maintaining a second wire fixture for the new transport.
func diagnosticFixture(t *testing.T, path, name string) map[string]any {
	t.Helper()
	src, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "internal", "collectors", path), nil, 0)
	if err != nil {
		t.Fatal("parse source of captured diagnostic fixture")
	}
	for _, decl := range src.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			v := spec.(*ast.ValueSpec)
			if len(v.Names) != 1 || v.Names[0].Name != name {
				continue
			}
			raw, err := strconv.Unquote(v.Values[0].(*ast.BasicLit).Value)
			var decoded map[string]any
			if err != nil || json.Unmarshal([]byte(raw), &decoded) != nil {
				t.Fatal("invalid captured diagnostic fixture")
			}
			return decoded
		}
	}
	t.Fatal("captured diagnostic fixture not found")
	return nil
}
