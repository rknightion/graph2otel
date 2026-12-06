package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/startupevent"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

func TestRun_FatalErrorUnblocksLogProducerBeforeDrain(t *testing.T) {
	for _, name := range []string{"tenant_startup", "admin_bind"} {
		t.Run(name, func(t *testing.T) {
			var startupErr error
			yaml := validStdoutYAML + fmt.Sprintf("checkpoint_dir: %q\n", t.TempDir())
			if name == "tenant_startup" {
				startupErr = errors.New("synthetic tenant startup failure")
			} else {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
				yaml += fmt.Sprintf("admin:\n  enabled: true\n  addr: %q\n", listener.Addr().String())
			}
			path := writeTempConfig(t, yaml)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			sink := &blockedLogOutput{started: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(sink.release) }) }
			started, failed, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
			producerDone := make(chan struct{})
			const pending = "admitted record awaiting the stalled sink"
			original := launchTenants
			t.Cleanup(func() { launchTenants = original })
			launchTenants = func(
				ctx context.Context, _ *config.Config, p *telemetry.Provider, _ *slog.Logger, _ tenantGeoIPReaders,
			) ([]admin.CollectorSource, map[admin.SkipKey]string, *graphclient.WorkloadLimiter, func(), error) {
				select {
				case <-sink.started:
				case <-ctx.Done():
					return nil, nil, nil, func() {}, ctx.Err()
				}
				e := p.CollectorEmitter(telemetry.Attribution{
					TenantID: "tenant-a", Collector: "entra.probe", Transport: telemetry.TransportGraph,
					TrafficClass: telemetry.TrafficClassSteadyState,
				})
				e.LogEvent(telemetry.Event{Name: "entra.probe", Body: pending, Timestamp: time.Now()})
				go func() {
					defer close(producerDone)
					close(started)
					for range 2048 {
						e.LogEvent(telemetry.Event{Name: "entra.probe", Body: "synthetic burst", Timestamp: time.Now()})
					}
				}()
				select {
				case <-failed:
				case <-ctx.Done():
				}
				return nil, nil, nil, func() {
					<-producerDone
					close(joined)
				}, startupErr
			}

			done := make(chan struct{})
			var code int
			go func() {
				defer close(done)
				code = run(ctx, []string{"-config", path}, sink, io.Discard)
			}()
			defer func() {
				cancel()
				release()
				select {
				case <-done:
				case <-time.After(8 * time.Second):
					t.Error("run did not exit after cleanup released the sink and stopped the process")
				}
			}()

			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("producer did not start behind a blocked log export")
			}
			select {
			case <-producerDone:
				t.Fatal("producer finished without the sink accepting the startup batch")
			case <-time.After(50 * time.Millisecond):
			}
			close(failed)
			select {
			case <-joined:
			case <-time.After(3 * time.Second):
				t.Fatal("fatal error did not release the tenant log producer while the sink was still blocked")
			}
			if ctx.Err() != nil {
				t.Fatal("the process context was stopped; test must isolate the fatal error")
			}
			release()
			select {
			case <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("run did not exit after the sink recovered")
			}
			if code != 1 {
				t.Errorf("run exit code = %d, want 1 for fatal error", code)
			}
			if !strings.Contains(sink.out.String(), pending) {
				t.Error("an admitted record was lost instead of draining after the sink recovered")
			}
		})
	}
}

type blockedLogOutput struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	out     bytes.Buffer
}

func (w *blockedLogOutput) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(startupevent.EventName)) {
		w.once.Do(func() { close(w.started) })
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}
