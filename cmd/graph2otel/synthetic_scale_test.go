package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/logpipeline"
	"github.com/rknightion/graph2otel/internal/telemetry"
	"github.com/rknightion/graph2otel/tools/scalegraph"
)

var scaleInputPath = flag.String("synthetic-scale-input", "", "scratch input for the isolated synthetic scale app")

// TestSyntheticScaleApp is the app entry point launched by the scale driver, not
// a benchmark or a fake collector. The test binary is an isolated process so
// its memory does not include the generator or OTLP receiver.
func TestSyntheticScaleApp(t *testing.T) {
	if *scaleInputPath == "" {
		t.Skip("run via just scale-graph; requires isolated loopback services")
	}
	data, err := os.ReadFile(*scaleInputPath)
	if err != nil {
		t.Fatal(err)
	}
	var in scalegraph.AppInput
	if err := json.Unmarshal(data, &in); err != nil {
		t.Fatal(err)
	}
	graph := scaleLoopbackURL(t, in.GraphEndpoint)
	scaleLoopbackURL(t, in.OTLPEndpoint)

	// The real client still sees HTTPS Graph URLs, including opaque next links.
	// Only this test process maps its final Graph round trip onto the fake wire.
	// Nothing in production config, auth or URL validation changes.
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	oldTransport := http.DefaultTransport
	http.DefaultTransport = scaleGraphTransport{target: graph, next: transport}
	defer func() { http.DefaultTransport = oldTransport }()

	samplePeak := sampleScaleHeap()
	defer samplePeak()
	ctx, cancel := context.WithTimeout(context.Background(), in.Scenario.Duration)
	defer cancel()
	// Collection may hit its deadline while the exporter still needs to drain.
	provider, err := telemetry.NewProvider(t.Context(), telemetry.Options{
		ServiceName: "graph2otel-synthetic", Protocol: "http", Endpoint: in.OTLPEndpoint,
		// The single final metrics export measures the visible gauge points,
		// without repeatedly counting the same observable snapshot.
		MetricInterval: in.Scenario.Duration + 2*time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	shutdown := sync.OnceValue(func() error {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), time.Minute)
		defer flushCancel()
		return provider.Shutdown(flushCtx)
	})
	defer shutdown()
	cfg := &config.Config{
		CheckpointDir: in.CheckpointDir,
		Profiles:      []string{}, // Only the explicitly selected collectors below.
		Collectors:    make(map[string]config.CollectorConfig),
	}
	cfg.Backfill.InitialLookback = in.Scenario.Lookback
	selected := in.Scenario.Collectors()
	enabled := true
	for _, name := range selected {
		interval := 24 * time.Hour // Snapshots run once; no cancellation mid-sweep.
		if !in.Scenario.LossProbe && scaleWindow(name) {
			interval = 0 // Keep the production window cadence.
		}
		cfg.Collectors[name] = config.CollectorConfig{Enabled: &enabled, Interval: interval}
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	const tenant = "synthetic-scale"
	var fleetCap atomic.Pointer[scalegraph.FleetCap]
	logger := slog.New(scaleFleetCapHandler{
		Handler: slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}), cap: &fleetCap,
	})
	source, err := tenantGeoIPReaders(nil).setupTenantWithGraphAndLicenseBuilders(
		ctx, startupTenantAuth(tenant), cfg, provider, logger,
		graphclient.NewWorkloadLimiter(), map[admin.SkipKey]string{}, &workers, graphclient.NewClient,
		func(context.Context, *graphclient.Client) (license.Capabilities, error) {
			return license.Capabilities{license.CapEntraP1: true, license.CapIntune: true, license.CapWorkloadIdentitiesPremium: true}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if source.Registry == nil || source.Status == nil {
		t.Fatalf("app did not start: %s", source.StartupFailure)
	}
	entries := source.Registry.Entries()
	if len(entries) != len(selected) {
		t.Fatalf("registered %d collectors, expected exactly %d", len(entries), len(selected))
	}
	for _, entry := range entries {
		if _, ok := cfg.Collectors[entry.Collector.Name()]; !ok {
			t.Fatalf("unexpected registration: %s", entry.Collector.Name())
		}
	}

	deadlineReached := !awaitScaleRuns(ctx, source.Status, selected, in.Scenario.WindowRuns)
	cancel()
	workers.Wait()
	drainErr := shutdown()
	peak := samplePeak()
	delivery := provider.Delivery().Logs
	out := scalegraph.AppResult{
		PeakHeapBytes: peak, PeakRSSBytes: scalePeakRSS(),
		LogExportFailures: delivery.ExportFailures + delivery.ForceFlushFailures + delivery.ShutdownFailures,
		DeadlineReached:   deadlineReached,
		HardwareFleetCap:  fleetCap.Load(),
		Collectors:        make(map[string]scalegraph.Collection, len(selected)),
		CheckpointFiles:   make(map[string]int64),
	}
	if drainErr != nil {
		out.DrainError = drainErr.Error()
	}
	readScaleCheckpoints(t, in.CheckpointDir, &out)
	status := source.Status.Snapshot()
	for _, entry := range entries {
		name := entry.Collector.Name()
		r := status[name]
		row := scalegraph.Collection{
			Runs: r.Runs, Failures: r.Failures, LastError: r.LastError,
			LastDurationNS: r.LastDuration.Nanoseconds(), CadenceNS: entry.Interval.Nanoseconds(),
		}
		if window, ok := entry.Collector.(collector.WindowCollector); ok {
			row.Window = scaleProgress(window, entry.Interval, r)
		}
		out.Collectors[name] = row
	}
	for _, v := range provider.Volume() {
		row, ok := out.Collectors[v.Collector]
		if !ok {
			continue
		}
		row.FetchedRows += v.SourceRecords
		row.EmittedLogs += v.LogPoints
		row.EmittedMetricPoints += v.MetricPoints
		out.Collectors[v.Collector] = row
	}
	result, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.ResultPath, result, 0o600); err != nil {
		t.Fatal(err)
	}
}

func scaleWindow(name string) bool {
	return strings.HasPrefix(name, "entra.signins.") || name == "entra.directory_audits"
}

func awaitScaleRuns(ctx context.Context, status *collector.StatusTracker, names []string, windowRuns int64) bool {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		all := true
		snapshot := status.Snapshot()
		for _, name := range names {
			want := int64(1)
			if scaleWindow(name) {
				want = windowRuns
			}
			if snapshot[name].Runs < want {
				all = false
				break
			}
		}
		if all {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// Observe the production warning rather than predicting the cap from the
// scenario. Older apps emit no such warning and must prove a real sweep.
type scaleFleetCapHandler struct {
	slog.Handler
	cap *atomic.Pointer[scalegraph.FleetCap]
}

func (h scaleFleetCapHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h scaleFleetCapHandler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	return h
}

func (h scaleFleetCapHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level == slog.LevelWarn || h.Handler.Enabled(ctx, level)
}

func (h scaleFleetCapHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Level == slog.LevelWarn && record.Message == "hardwareinventory: fleet exceeds sweep threshold; skipping hardware inventory" {
		var cap scalegraph.FleetCap
		var collectorName string
		record.Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "collector":
				collectorName = a.Value.String()
			case "fleet_size":
				if a.Value.Kind() == slog.KindInt64 {
					cap.FleetSize = a.Value.Int64()
				}
			case "threshold":
				if a.Value.Kind() == slog.KindInt64 {
					cap.Threshold = a.Value.Int64()
				}
			}
			return true
		})
		if collectorName == "intune.hardware_inventory" {
			h.cap.Store(&cap)
		}
	}
	if h.Handler.Enabled(ctx, record.Level) {
		return h.Handler.Handle(ctx, record)
	}
	return nil
}

func scaleProgress(c collector.WindowCollector, cadence time.Duration, run collector.CollectorRun) *scalegraph.Progress {
	p := &scalegraph.Progress{}
	if !run.LastStarted.IsZero() {
		queryTarget := run.LastStarted.Add(-c.Lag()).UTC().Truncate(time.Second)
		// These registered Graph windows use the default logpipeline safety lag
		// in addition to the scheduler's window lag. Do not count it as backlog.
		target := queryTarget.Add(-logpipeline.DefaultSafetyLag)
		p.QueryTarget, p.Target = &queryTarget, &target
	}
	if reporter, ok := c.(collector.CheckpointReporter); ok {
		if cp := reporter.CheckpointState(); cp != nil && !cp.Watermark.IsZero() {
			p.Watermark, p.SeenIDs = &cp.Watermark, cp.SeenIDs
			if p.Target != nil {
				gap := p.Target.Sub(cp.Watermark)
				ns := gap.Nanoseconds()
				p.TargetGapNS = &ns
				if run.Runs >= 2 {
					kept := run.Failures == 0 && run.LastDuration <= cadence && gap <= cadence
					p.KeptUp = &kept
				}
			}
		}
	}
	return p
}

func readScaleCheckpoints(t *testing.T, dir string, out *scalegraph.AppResult) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		out.CheckpointBytes += info.Size()
		out.CheckpointFiles[entry.Name()] = info.Size()
	}
}

func sampleScaleHeap() func() uint64 {
	stop, done := make(chan struct{}), make(chan struct{})
	var peak uint64
	go func() {
		defer close(done)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		for {
			metrics.Read(samples)
			peak = max(peak, samples[0].Value.Uint64())
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
		}
	}()
	return sync.OnceValue(func() uint64 {
		close(stop)
		<-done
		return peak
	})
}

func scalePeakRSS() *uint64 {
	if runtime.GOOS != "linux" {
		return nil
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil
	}
	for line := range strings.Lines(string(data)) {
		if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "VmHWM:" && fields[2] == "kB" {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				bytes := kb * 1024
				return &bytes
			}
		}
	}
	return nil
}

func scaleLoopbackURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		t.Fatalf("expected a numeric loopback HTTP endpoint, got %q", raw)
	}
	return u
}

type scaleGraphTransport struct {
	target *url.URL
	next   *http.Transport
}

func (tr scaleGraphTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "graph.microsoft.com" {
		return nil, errors.New("synthetic Graph transport rejected non-Graph destination")
	}
	clone := r.Clone(r.Context())
	clone.URL.Scheme, clone.URL.Host = tr.target.Scheme, tr.target.Host
	clone.Host = tr.target.Host
	clone.Header.Del("Authorization") // Not even the synthetic token crosses the socket.
	return tr.next.RoundTrip(clone)
}
