// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/auth"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// Beta and high-volume collectors are off before start-up, so the start-up log
// is the only place that says why.
func TestStartupLogSaysWhyOptInCollectorsAreOff(t *testing.T) {
	var logs bytes.Buffer
	// Message trace is only a candidate where Exchange Online is configured.
	cfg := loadProfileTestConfig(t, `tenants: [{tenant_id: "`+profileTestTenant+`", exchange_online: {enabled: true}}]
collectors: {entra.risky_users: {enabled: true}, entra.risky_agents: {enabled: true}}
`)
	provider, err := telemetry.NewProvider(context.Background(), telemetry.Options{Protocol: "stdout", StdoutWriter: &strings.Builder{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var wg sync.WaitGroup
	_, err = tenantGeoIPReaders(nil).setupTenantWithGraphAndLicenseBuilders(
		ctx, startupTenantAuth(profileTestTenant), cfg, provider,
		slog.New(slog.NewTextHandler(&logs, nil)), graphclient.NewWorkloadLimiter(), map[admin.SkipKey]string{}, &wg,
		func(context.Context, *auth.TenantAuth, graphclient.Options) (*graphclient.Client, error) {
			return &graphclient.Client{TenantID: profileTestTenant}, nil
		},
		func(context.Context, *graphclient.Client) (license.Capabilities, error) {
			return allAvailabilityTestCapabilities(), nil
		},
	)
	wg.Wait()
	if err != nil {
		t.Fatalf("tenant startup failed: %v", err)
	}

	line := func(reason string) string {
		t.Helper()
		var found []string
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, `msg="skipping collectors"`) && strings.Contains(l, `reason="`+reason+`"`) {
				found = append(found, l)
			}
		}
		if len(found) != 1 {
			t.Fatalf("got %d summary lines for %q, want 1:\n%s", len(found), reason, logs.String())
		}
		t.Log(found[0])
		return found[0]
	}
	beta := line("beta; enable explicitly to opt in")
	highVolume := line("high volume; enable explicitly to opt in")
	if !strings.Contains(highVolume, "m365.message_trace") {
		t.Errorf("high-volume line does not name m365.message_trace: %s", highVolume)
	}
	if strings.Contains(beta, "entra.risky_agents") {
		t.Errorf("beta line names a collector the config enables: %s", beta)
	}
	if !strings.Contains(beta, "entra.pim_alerts") {
		t.Errorf("beta line does not name entra.pim_alerts: %s", beta)
	}
}
