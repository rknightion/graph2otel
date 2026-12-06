package main

import (
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/auth"
	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectordoc"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func eventHubTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestEventHubSourceConfiguration(t *testing.T) {
	const base = "otlp:\n  protocol: stdout\ntenants:\n  - tenant_id: 11111111-1111-1111-1111-111111111111\n"
	const settings = "    eventhub_ingest:\n      namespace: example.servicebus.windows.net\n      hub: diagnostics\n      consumer_group: graph2otel\n"
	const source = "    collectors:\n      entra.directory_audits:\n        source: eventhub\n"
	for _, row := range []struct{ name, yaml, rejection string }{
		{"valid", base + settings + source, ""},
		{"missing hub", base + source, "eventhub_ingest is required"},
		{"inline connection string", base + settings + "      connection_string: do-not-print-this\n" + source, "eventhub_ingest.connection_string"},
		{"non diagnostic", base + settings + strings.ReplaceAll(source, "entra.directory_audits", "entra.users"), "source is only valid"},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg, err := loadValidatedConfig(writeTempConfig(t, row.yaml))
			if row.rejection != "" {
				if err == nil || !strings.Contains(err.Error(), row.rejection) || strings.Contains(err.Error(), "do-not-print-this") {
					t.Fatal("config did not report the expected bounded validation error")
				}
				return
			}
			if err != nil || cfg.CollectorSource(cfg.Tenants[0].TenantID, "entra.directory_audits") != "eventhub" {
				t.Fatalf("did not load Event Hub source configuration: %v", err)
			}
		})
	}
}

func TestAllDiagnosticFactoriesVisibleWithoutTransport(t *testing.T) {
	for i, factory := range collectors.BlobAll() {
		c := factory(collectors.BlobDeps{})
		if c == nil {
			t.Errorf("diagnostic factory #%d declined with no live transport; it is invisible to collector documentation", i)
			continue
		}
		mapped, ok := c.(interface {
			DiagnosticConfig() blobpipeline.ContainerConfig
		})
		if !ok || mapped.DiagnosticConfig().Map == nil || mapped.DiagnosticConfig().DiagnosticCategory() == "" {
			t.Errorf("diagnostic collector %q did not expose a usable route without a live transport", c.Name())
		}
	}
}

func TestEventHubCollectorDocsCoverActualRoutes(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	cfg := config.Default()
	file := filepath.Join(t.TempDir(), "connection")
	// An offline construction check only. No SDK operation opens a link.
	const localDummy = "Endpoint=sb://127.0.0.1;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;EntityPath=diagnostics"
	if err := os.WriteFile(file, []byte(localDummy), 0o600); err != nil {
		t.Fatal("write test connection file")
	}
	cfg.Tenants = []config.TenantConfig{{TenantID: tenant, EventHubIngest: config.EventHubIngestConfig{
		Namespace: "127.0.0.1", Hub: "diagnostics", ConsumerGroup: "graph2otel-test", ConnectionStringFile: file,
	}}}
	cfg.Collectors = map[string]config.CollectorConfig{}
	want := map[string]string{}
	caps := license.Capabilities{}
	diagnostics := map[string]collector.Collector{}
	for _, factory := range collectors.BlobAll() {
		c := factory(collectors.BlobDeps{})
		cfg.Collectors[c.Name()] = config.CollectorConfig{Source: "eventhub"}
		mapped := c.(interface {
			DiagnosticConfig() blobpipeline.ContainerConfig
		}).DiagnosticConfig()
		want[c.Name()] = mapped.DiagnosticCategory()
		diagnostics[c.Name()] = c
		if decl, ok := c.(license.CapabilityRequirer); ok {
			caps[decl.RequiredCapability()] = true
		}
	}
	inventory := resolveAvailabilityInventory(cfg, tenant, caps, true)
	var paths runtimeFactoryVisitor
	visitRegisteredCollectorFactories(&paths)
	registry := collector.NewRegistry()
	var failures []availabilityStartupFailure
	reason, err := registerEventHubCollectors(cfg, &auth.TenantAuth{TenantID: tenant}, caps,
		checkpoint.NewStore(t.TempDir()), eventHubTestLogger(), tenantSelfIdentity{}, registry,
		map[admin.SkipKey]string{}, paths.blob, inventory, &failures, telemetrytest.New().Emitter())
	if err != nil || reason != "" || len(failures) != 0 {
		t.Fatalf("register Event Hub variants: reason=%q err=%v", reason, err)
	}
	registered := make(map[string]bool)
	for _, entry := range registry.Entries() {
		c := entry.Collector
		if collector.TransportOf(c) != telemetry.TransportEventHub || entry.Interval <= 0 || registered[c.Name()] {
			t.Errorf("invalid registered Event Hub route %q", c.Name())
		}
		registered[c.Name()] = true
		if err := collectors.CheckConflicts([]collector.Collector{c, diagnostics[c.Name()]}); err == nil {
			t.Errorf("Event Hub route %q can be run alongside its blob mapper", c.Name())
		}
	}
	for name := range want {
		if !registered[name] {
			t.Errorf("diagnostic collector %q missing from Event Hub runtime registration", name)
		}
	}
	if err := checkRegistryConflicts(registry); err != nil {
		t.Fatalf("a single Event Hub registration for each route must not conflict: %v", err)
	}
	for _, factory := range paths.window {
		graph := factory(snapshotWindowDeps()).Collector
		if graph == nil || graph.Name() != "entra.directory_audits" {
			continue
		}
		for _, entry := range registry.Entries() {
			if entry.Collector.Name() == graph.Name() && collectors.CheckConflicts([]collector.Collector{entry.Collector, graph}) == nil {
				t.Fatal("Event Hub and Graph accepted for the same audit collector")
			}
		}
	}

	snapshot, window, blob, o365, mdca, exo, hunt := registrySnapshot()
	rows, err := collectordoc.Rows(snapshot, window, blob, o365, mdca, exo, hunt, filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("collectordoc Rows: %v", err)
	}
	got := map[string]string{}
	for _, row := range rows {
		if row.EventHubCategory != "" {
			got[row.Name] = row.EventHubCategory
		}
	}
	if !maps.Equal(got, want) {
		t.Error("the collector reference has an Event Hub category missing or not present in the registered diagnostic factories")
	}
}
