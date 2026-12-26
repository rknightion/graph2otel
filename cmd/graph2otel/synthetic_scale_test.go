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
	"github.com/rknightion/graph2otel/internal/auth"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/logpipeline"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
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
	// Mirror production (signal.NotifyContext): the app context has no deadline
	// and is cancelled cleanly when the collection window finishes. Putting a
	// deadline directly on the app context causes x/time/rate.Limiter.Wait to
	// fail fast before the deadline expires (ctx.Err() == nil), turning a
	// shutdown-interrupted tick into spurious failures.
	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), in.Scenario.Duration)
	defer waitCancel()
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
		cc := config.CollectorConfig{Enabled: &enabled, Interval: interval}
		if !in.Scenario.LossProbe && scaleWindow(name) {
			cc.Interval = 0 // Keep the production window cadence.
		}
		if scaleWindow(name) && in.Scenario.Overlap > 0 {
			overlap := in.Scenario.Overlap
			cc.Overlap = &overlap
		}
		cfg.Collectors[name] = cc
	}
	var workers sync.WaitGroup
	defer func() {
		appCancel()
		workers.Wait()
	}()
	const tenant = "synthetic-scale"
	var fleetCap atomic.Pointer[scalegraph.FleetCap]
	logger := slog.New(scaleFleetCapHandler{
		Handler: slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}), cap: &fleetCap,
	})
	var attemptsMu sync.Mutex
	attemptsByCollector := map[string][]graphclient.AttemptTiming{}
	buildClient := func(ctx context.Context, ta *auth.TenantAuth, opts graphclient.Options) (*graphclient.Client, error) {
		opts.OnAttempt = func(a graphclient.AttemptTiming) {
			name, _, _, ok := scalegraph.ParseEventRequest(a.URL)
			if !ok {
				return
			}
			attemptsMu.Lock()
			attemptsByCollector[name] = append(attemptsByCollector[name], a)
			attemptsMu.Unlock()
		}
		return graphclient.NewClient(ctx, ta, opts)
	}
	source, err := tenantGeoIPReaders(nil).setupTenantWithGraphAndLicenseBuilders(
		appCtx, startupTenantAuth(tenant), cfg, provider, logger,
		graphclient.NewWorkloadLimiter(), map[admin.SkipKey]string{}, &workers, buildClient,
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

	deadlineReached := !awaitScaleRuns(waitCtx, source.Status, selected, in.Scenario.WindowRuns)
	appCancel()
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
	runsHistory := source.Status.RunsSnapshot()
	attemptsMu.Lock()
	recordedAttempts := attemptsByCollector
	attemptsMu.Unlock()
	for _, entry := range entries {
		name := entry.Collector.Name()
		r := status[name]
		row := scalegraph.Collection{
			Runs: r.Runs, Failures: r.Failures, LastError: r.LastError,
			LastDurationNS: r.LastDuration.Nanoseconds(), CadenceNS: entry.Interval.Nanoseconds(),
		}
		if window, ok := entry.Collector.(collector.WindowCollector); ok {
			p := scaleProgress(window, entry.Interval, r)
			p.Ticks, p.InterruptedTick = scaleTickReports(runsHistory[name], recordedAttempts[name])
			row.Window = p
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

func scaleTickReports(runs []collector.RunRecord, attempts []graphclient.AttemptTiming) ([]scalegraph.TickReport, *scalegraph.InterruptedTickReport) {
	ticks := make([]scalegraph.TickReport, 0, len(runs))
	idx := 0
	for i, run := range runs {
		for idx < len(attempts) && attempts[idx].StartedAt.Before(run.Started) {
			idx++
		}
		startIdx := idx
		for idx < len(attempts) && !attempts[idx].StartedAt.After(run.Finished) {
			idx++
		}
		stats := summarizeTickAttempts(attempts[startIdx:idx])
		ticks = append(ticks, scalegraph.TickReport{
			Tick:               i + 1,
			StartedAt:          run.Started.UTC(),
			FinishedAt:         run.Finished.UTC(),
			DurationNS:         run.Duration.Nanoseconds(),
			Success:            run.Success,
			Error:              run.Error,
			WindowFrom:         stats.windowFrom,
			WindowTo:           stats.windowTo,
			PagesWalked:        stats.pagesWalked,
			HTTPAttempts:       stats.httpAttempts,
			HTTP429:            stats.http429,
			RowsFetched:        run.Outcome.Counts.Fetched,
			RowsNew:            run.Outcome.Counts.Emitted,
			RowsDeduped:        run.Outcome.Counts.Deduped,
			LimiterWaitNS:      stats.limiterWaitNS,
			NetworkRoundTripNS: stats.networkRTTNS,
			ThrottleBackoffNS:  stats.throttleBackoffNS,
			RetryWaitNS:        stats.retryWaitNS,
		})
	}
	var interrupted *scalegraph.InterruptedTickReport
	if idx < len(attempts) {
		trailing := attempts[idx:]
		first, last := trailing[0], trailing[len(trailing)-1]
		stats := summarizeTickAttempts(trailing)
		interrupted = &scalegraph.InterruptedTickReport{
			Tick:               len(runs) + 1,
			StartedAt:          first.StartedAt.UTC(),
			FinishedAt:         last.FinishedAt.UTC(),
			DurationNS:         last.FinishedAt.Sub(first.StartedAt).Nanoseconds(),
			WindowFrom:         stats.windowFrom,
			WindowTo:           stats.windowTo,
			PagesWalked:        stats.pagesWalked,
			HTTPAttempts:       stats.httpAttempts,
			HTTP429:            stats.http429,
			LimiterWaitNS:      stats.limiterWaitNS,
			NetworkRoundTripNS: stats.networkRTTNS,
			ThrottleBackoffNS:  stats.throttleBackoffNS,
			RetryWaitNS:        stats.retryWaitNS,
		}
	}
	return ticks, interrupted
}

type tickAttemptStats struct {
	windowFrom        *time.Time
	windowTo          *time.Time
	pagesWalked       uint64
	httpAttempts      uint64
	http429           uint64
	limiterWaitNS     int64
	networkRTTNS      int64
	throttleBackoffNS int64
	retryWaitNS       int64
}

func summarizeTickAttempts(attempts []graphclient.AttemptTiming) tickAttemptStats {
	var s tickAttemptStats
	var prevFinished time.Time
	for _, a := range attempts {
		s.httpAttempts++
		if s.windowFrom == nil {
			if _, from, to, ok := scalegraph.ParseEventRequest(a.URL); ok {
				s.windowFrom = &from
				s.windowTo = &to
			}
		}
		if a.StatusCode == http.StatusOK {
			s.pagesWalked++
		}
		if a.StatusCode == http.StatusTooManyRequests {
			s.http429++
		}
		s.limiterWaitNS += a.LimiterWait.Nanoseconds()
		s.networkRTTNS += a.NetworkRTT.Nanoseconds()
		s.throttleBackoffNS += a.ThrottleBackoff.Nanoseconds()
		if a.RetryAttempt > 0 && !prevFinished.IsZero() {
			if gap := a.StartedAt.Sub(prevFinished); gap > 0 {
				s.retryWaitNS += gap.Nanoseconds()
			}
		}
		prevFinished = a.FinishedAt
	}
	return s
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

func TestScaleTickReportsAggregatesCompletedAndInterruptedTicks(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	wFrom := t0.Add(-2 * time.Hour)
	wTo := t0.Add(-15 * time.Minute)
	eventURL := "https://graph.microsoft.com/v1.0/auditLogs/signIns?" + url.Values{
		"$filter":  {"createdDateTime ge " + wFrom.Format(time.RFC3339) + " and createdDateTime le " + wTo.Format(time.RFC3339)},
		"$orderby": {"createdDateTime asc"},
	}.Encode()

	runs := []collector.RunRecord{
		{
			Started:  t0,
			Finished: t0.Add(10 * time.Second),
			Duration: 10 * time.Second,
			Success:  true,
			Outcome: recordoutcome.Summary{
				Result: recordoutcome.ResultSuccess,
				Counts: recordoutcome.Counts{Fetched: 1500, Mapped: 1500, Emitted: 500, Deduped: 1000},
			},
		},
	}
	attempts := []graphclient.AttemptTiming{
		{
			StartedAt:       t0.Add(time.Second),
			FinishedAt:      t0.Add(3 * time.Second),
			URL:             eventURL,
			LimiterWait:     1500 * time.Millisecond,
			NetworkRTT:      20 * time.Millisecond,
			ThrottleBackoff: 480 * time.Millisecond,
			StatusCode:      http.StatusTooManyRequests,
		},
		{
			StartedAt:    t0.Add(6 * time.Second), // 3s Kiota retry wait after 3s finish.
			FinishedAt:   t0.Add(8 * time.Second),
			URL:          eventURL,
			RetryAttempt: 1,
			LimiterWait:  1980 * time.Millisecond,
			NetworkRTT:   20 * time.Millisecond,
			StatusCode:   http.StatusOK,
		},
		// Trailing attempt belonging to an in-flight tick cancelled at shutdown.
		{
			StartedAt:   t0.Add(5 * time.Minute),
			FinishedAt:  t0.Add(5*time.Minute + 2*time.Second),
			URL:         eventURL,
			LimiterWait: 1900 * time.Millisecond,
			NetworkRTT:  15 * time.Millisecond,
			StatusCode:  http.StatusOK,
		},
	}

	ticks, interrupted := scaleTickReports(runs, attempts)
	if len(ticks) != 1 {
		t.Fatalf("ticks len = %d, want 1", len(ticks))
	}
	got := ticks[0]
	if got.PagesWalked != 1 || got.HTTPAttempts != 2 || got.HTTP429 != 1 ||
		got.RowsFetched != 1500 || got.RowsNew != 500 || got.RowsDeduped != 1000 ||
		got.LimiterWaitNS != (3480*time.Millisecond).Nanoseconds() ||
		got.NetworkRoundTripNS != (40*time.Millisecond).Nanoseconds() ||
		got.ThrottleBackoffNS != (480*time.Millisecond).Nanoseconds() ||
		got.RetryWaitNS != (3*time.Second).Nanoseconds() ||
		got.WindowFrom == nil || !got.WindowFrom.Equal(wFrom) ||
		got.WindowTo == nil || !got.WindowTo.Equal(wTo) {
		t.Fatalf("tick 1 = %+v", got)
	}
	if interrupted == nil || interrupted.Tick != 2 || interrupted.PagesWalked != 1 ||
		interrupted.LimiterWaitNS != (1900*time.Millisecond).Nanoseconds() ||
		interrupted.NetworkRoundTripNS != (15*time.Millisecond).Nanoseconds() {
		t.Fatalf("interrupted tick = %+v", interrupted)
	}
}
