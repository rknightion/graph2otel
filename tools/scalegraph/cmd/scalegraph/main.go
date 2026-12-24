// Command scalegraph drives the separate synthetic app process and emits an evidence report.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/rknightion/graph2otel/tools/scalegraph"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type report struct {
	Schema    int                                 `json:"schema_version"`
	Revision  string                              `json:"app_source_revision"`
	Expect    string                              `json:"expectation"`
	GoVersion string                              `json:"go_version"`
	OS        string                              `json:"os"`
	Arch      string                              `json:"arch"`
	CPUs      int                                 `json:"cpus"`
	ElapsedNS int64                               `json:"elapsed_ns"`
	Scenario  scalegraph.Scenario                 `json:"scenario"`
	App       *scalegraph.AppResult               `json:"app"`
	Graph     map[string]scalegraph.GraphCounters `json:"graph"`
	OTLP      scalegraph.SinkResult               `json:"otlp"`
	Errors    []string                            `json:"errors"`
}

func run() error {
	var s scalegraph.Scenario
	app := flag.String("app", "", "absolute path to the test-only graph2otel binary (set by just)")
	revision := flag.String("source-revision", "unknown", "revision used to build the app")
	expect := flag.String("expect", "observe", "observe, loss, or lossless; the latter two need -loss-probe")
	flag.IntVar(&s.Users, "users", 500_000, "directory user population")
	flag.IntVar(&s.EntraDevices, "entra-devices", 100_000, "directory device population")
	flag.IntVar(&s.ManagedDevices, "managed-devices", 100_000, "managed device population")
	flag.IntVar(&s.SignInsPerDay, "sign-ins-per-day", 10_000_000, "total of the four sign-in slices, or just interactive in loss-probe mode")
	flag.IntVar(&s.AuditsPerDay, "audits-per-day", 100_000, "directory audit events per 24 hours")
	flag.DurationVar(&s.PageLatency, "page-latency", 10*time.Millisecond, "delay per successful Graph page or batch")
	flag.DurationVar(&s.SinkLatency, "sink-latency", 20*time.Millisecond, "delay before acknowledging each OTLP log export")
	flag.IntVar(&s.Batch429Every, "batch-429-every", 997, "throttle the first hardware subrequest for every Nth device; 0 disables")
	flag.DurationVar(&s.Lookback, "lookback", 5*time.Minute, "initial window lookback")
	flag.DurationVar(&s.Overlap, "overlap", 0, "steady-state overlap override for sign-in and directory-audit windows (0 = collector default 2h)")
	flag.DurationVar(&s.Duration, "duration", 12*time.Minute, "bounded collection time (excludes up to 1 minute to drain)")
	flag.Int64Var(&s.WindowRuns, "window-runs", 1, "how many completed ticks each window collector should have")
	flag.BoolVar(&s.LossProbe, "loss-probe", false, "run only the interactive sign-in collector, once")
	flag.Parse()
	if err := validate(s, *app, *expect); err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "graph2otel-scale-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	checkpointDir := filepath.Join(dir, "checkpoints")
	if err := os.Mkdir(checkpointDir, 0o700); err != nil {
		return err
	}

	start := time.Now()
	graph := scalegraph.NewGraph(s, start.UTC().Truncate(time.Second))
	graphServer := httptest.NewServer(graph)
	defer graphServer.Close()
	sink := scalegraph.NewSink(s.SinkLatency)
	sinkServer := httptest.NewServer(sink)
	defer sinkServer.Close()
	input := scalegraph.AppInput{
		Scenario: s, GraphEndpoint: graphServer.URL, OTLPEndpoint: sinkServer.URL,
		CheckpointDir: checkpointDir, ResultPath: filepath.Join(dir, "app-result.json"),
	}
	b, err := json.Marshal(input)
	if err != nil {
		return err
	}
	inputPath := filepath.Join(dir, "app-input.json")
	if err := os.WriteFile(inputPath, b, 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.Duration+90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, *app, "-test.run=^TestSyntheticScaleApp$", "-test.timeout=0", "-synthetic-scale-input", inputPath) //nolint:gosec // G204: executable is the explicitly supplied local test binary.
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir}                                                                                 // No Azure, OTEL, proxy, or repository config environment.
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stderr, os.Stderr
	appErr := cmd.Run()
	// Close drains outstanding HTTP handler work before taking the independent snapshots.
	graphServer.Close()
	sinkServer.Close()
	out := report{
		Schema: 1, Revision: *revision, Expect: *expect, GoVersion: runtime.Version(), OS: runtime.GOOS,
		Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), ElapsedNS: time.Since(start).Nanoseconds(),
		Scenario: s, Graph: graph.Snapshot(), OTLP: sink.Snapshot(), Errors: []string{},
	}
	if appErr != nil {
		out.Errors = append(out.Errors, fmt.Sprintf("app process: %v", appErr))
	}
	res, err := os.ReadFile(input.ResultPath) //nolint:gosec // G304: fixed filename in the private scratch directory.
	if err != nil {
		out.Errors = append(out.Errors, "app did not produce a measurement")
	} else if err := json.Unmarshal(res, &out.App); err != nil {
		out.Errors = append(out.Errors, "invalid app measurement")
	}
	out.check(*expect)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	if len(out.Errors) != 0 {
		return fmt.Errorf("scale harness: %d validation errors (see JSON report)", len(out.Errors))
	}
	return nil
}

func validate(s scalegraph.Scenario, app, expect string) error {
	if !filepath.IsAbs(app) || flag.NArg() != 0 {
		return errors.New("use just scale-graph (an absolute -app and no trailing arguments are required)")
	}
	if s.Users < 1 || s.EntraDevices < 1 || s.ManagedDevices < 1 || max(s.Users, s.EntraDevices, s.ManagedDevices) > 10_000_000 ||
		s.SignInsPerDay < 1 || s.AuditsPerDay < 1 || max(s.SignInsPerDay, s.AuditsPerDay) > 100_000_000 ||
		s.WindowRuns < 1 || s.Lookback <= 0 || s.Lookback > 24*time.Hour || s.Duration <= 0 || s.Duration > 2*time.Hour ||
		s.PageLatency < 0 || s.PageLatency > 5*time.Second || s.SinkLatency < 0 || s.SinkLatency > 5*time.Second || s.Batch429Every < 0 {
		return errors.New("invalid population, event rate, time bound, batch throttle or run count")
	}
	if s.Overlap != 0 && (s.Overlap < time.Minute || s.Overlap > 24*time.Hour) {
		return errors.New("overlap must be 0 (collector default) or within [1m, 24h]")
	}
	if (expect != "observe" && expect != "loss" && expect != "lossless") ||
		(!s.LossProbe && expect != "observe") || (s.LossProbe && s.WindowRuns != 1) {
		return errors.New("loss and lossless assertions require -loss-probe with one window")
	}
	return nil
}

func (out *report) check(expect string) {
	if out.App == nil {
		return
	}
	if out.App.DrainError != "" || out.App.LogExportFailures != 0 || out.OTLP.Invalid != 0 {
		out.Errors = append(out.Errors, "OTLP did not drain cleanly or yielded invalid records")
	}
	for name, g := range out.Graph {
		if g.Rejected > 0 {
			out.Errors = append(out.Errors, "unexpected Graph requests: "+name)
		}
	}
	managed := out.Scenario.ManagedDevices
	if managed < 1 {
		out.Errors = append(out.Errors, "invalid managed device population")
		return
	}
	devices := uint64(managed)
	var expectedBatch429 uint64
	if every := out.Scenario.Batch429Every; every > 0 {
		expectedBatch429 = devices / uint64(every)
	}
	for _, name := range out.Scenario.Collectors() {
		app := out.App.Collectors[name]
		sink := out.OTLP.Collectors[name]
		wire := out.Graph[name]
		want := int64(1)
		if app.Window != nil {
			want = out.Scenario.WindowRuns
		}
		if app.Runs < want || app.Failures != 0 {
			out.Errors = append(out.Errors, fmt.Sprintf("collector did not complete the requested runs successfully: %s (completed=%d failed=%d wanted=%d)", name, app.Runs, app.Failures, want))
		}
		if sink.Logs > app.EmittedLogs {
			out.Errors = append(out.Errors, "OTLP received more records than the app emitted: "+name)
		}
		if app.Window != nil {
			if app.Window.Watermark == nil || wire.TerminalPages == 0 || app.FetchedRows == 0 || app.EmittedLogs == 0 || sink.Logs == 0 {
				out.Errors = append(out.Errors, "window did not prove source, emit, receipt and durable progress: "+name)
			}
			if app.Window.KeptUp != nil && !*app.Window.KeptUp {
				out.Errors = append(out.Errors, "window did not keep up with cadence: "+name)
			}
		}
		switch name {
		case "entra.users", "entra.devices":
			if wire.CountResponses == 0 || app.EmittedMetricPoints == 0 || sink.MetricPoints == 0 {
				out.Errors = append(out.Errors, "directory counts did not reach OTLP: "+name)
			}
		case "intune.devices":
			// This collector also fetches the one overview singleton.
			if wire.TerminalPages != 1 || wire.RowsServed != devices+1 || app.FetchedRows != devices+1 ||
				app.EmittedLogs != devices || sink.Logs == 0 || sink.Logs != sink.DistinctLogIDs || sink.MetricPoints == 0 {
				out.Errors = append(out.Errors, "managed device sweep was incomplete at source or absent at OTLP")
			}
		case "intune.hardware_inventory":
			out.checkHardware(devices, expectedBatch429, app, wire, sink)
		}
	}
	if expect == "observe" {
		return
	}
	const name = "entra.signins.interactive"
	app, wire, sink := out.App.Collectors[name], out.Graph[name], out.OTLP.Collectors[name]
	// This is one initial, terminal window of valid distinct records. A network
	// failure, partial scan or missing sink cannot masquerade as SDK queue loss.
	if app.Window == nil || app.Window.Watermark == nil || wire.Pages < 2 || wire.TerminalPages != 1 ||
		app.FetchedRows < 5_000 || wire.RowsServed != app.FetchedRows ||
		app.EmittedLogs != app.FetchedRows || sink.Logs == 0 || sink.Logs != sink.DistinctLogIDs {
		out.Errors = append(out.Errors, "invalid loss experiment: need >=5000 fetched and emitted rows over multiple pages, with distinct OTLP receipts")
		return
	}
	if (expect == "loss" && sink.Logs >= app.EmittedLogs) || (expect == "lossless" && sink.Logs != app.EmittedLogs) {
		out.Errors = append(out.Errors, fmt.Sprintf("OTLP gap did not match %s: emitted=%d received=%d", expect, app.EmittedLogs, sink.Logs))
	}
}

func (out *report) checkHardware(devices, expectedBatch429 uint64, app scalegraph.Collection, wire scalegraph.GraphCounters, sink scalegraph.Receipt) {
	if wire.TerminalPages != 1 || wire.RowsServed != devices {
		out.Errors = append(out.Errors, "hardware device ID list did not complete")
		return
	}
	if cap := out.App.HardwareFleetCap; cap != nil {
		if cap.FleetSize != int64(out.Scenario.ManagedDevices) || cap.Threshold <= 0 || cap.FleetSize <= cap.Threshold ||
			wire.BatchRequests != 0 || wire.BatchRows != 0 || wire.Batch429 != 0 || app.FetchedRows != devices ||
			app.EmittedLogs != 0 || app.EmittedMetricPoints != 0 || sink != (scalegraph.Receipt{}) {
			out.Errors = append(out.Errors, "hardware fleet cap warning disagreed with source or OTLP activity")
		}
		return
	}
	// Each injected inner 429 is transient. The retry must recover the device
	// without replaying its successful siblings. Logical app records count
	// each list row and successful detail row, not the retry attempts.
	if wire.BatchRequests == 0 || wire.Batch429 != expectedBatch429 || wire.BatchRows != devices ||
		app.FetchedRows != 2*devices || app.EmittedLogs != devices || sink.Logs == 0 ||
		sink.Logs != sink.DistinctLogIDs || sink.MetricPoints == 0 {
		out.Errors = append(out.Errors, "hardware batch sweep was incomplete at source or absent at OTLP")
	}
}
