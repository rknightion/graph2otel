package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/auth"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// Microsoft lists Application permission as "Not supported" for
// GET /security/labels/retentionLabels, so the collector that reads it must not
// run unless a tenant config turns it on.
// https://learn.microsoft.com/en-us/graph/api/security-labelsroot-list-retentionlabel?view=graph-rest-1.0
func TestRetentionLabelsRunOnlyWhenExplicitlyEnabled(t *testing.T) {
	const name = "purview.retention_labels"
	const tenant = `tenants: [{tenant_id: "` + profileTestTenant + `"}]`

	t.Run("default", func(t *testing.T) {
		var logs bytes.Buffer
		cfg := loadProfileTestConfig(t, tenant)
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
		skips := map[admin.SkipKey]string{}
		source, err := tenantGeoIPReaders(nil).setupTenantWithGraphAndLicenseBuilders(
			ctx, startupTenantAuth(profileTestTenant), cfg, provider,
			slog.New(slog.NewTextHandler(&logs, nil)), graphclient.NewWorkloadLimiter(), skips, &wg,
			func(context.Context, *auth.TenantAuth, graphclient.Options) (*graphclient.Client, error) {
				return &graphclient.Client{TenantID: profileTestTenant}, nil
			},
			func(context.Context, *graphclient.Client) (license.Capabilities, error) {
				return allAvailabilityTestCapabilities(), nil
			},
		)
		wg.Wait()
		if err != nil || source.Registry == nil || source.Availability == nil {
			t.Fatalf("tenant startup failed: %v, source %+v", err, source)
		}

		if slices.Contains(profileTestRegistryNames(source), name) {
			t.Errorf("%s is registered with default settings", name)
		}
		wantLog := `msg="skipping collector" tenant=` + profileTestTenant + ` collector=` + name +
			` reason="Microsoft does not support application access; enable explicitly to opt in"`
		if !strings.Contains(logs.String(), wantLog) {
			t.Errorf("start-up log lacks %q", wantLog)
		}

		server := admin.New(config.AdminConfig{Enabled: true}, []admin.CollectorSource{source}, skips, nil, nil, nil, nil)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/status.json", nil))
		var payload struct {
			Tenants []struct {
				Collectors []admin.CollectorStatus
			}
		}
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || len(payload.Tenants) != 1 {
			t.Fatalf("decode status response: %v, tenants %d", err, len(payload.Tenants))
		}
		found := false
		for _, row := range payload.Tenants[0].Collectors {
			if row.Name != name {
				continue
			}
			found = true
			if row.Enabled || row.Availability == nil || row.Availability.State != "disabled" ||
				string(row.Availability.Reason) != "app_only_unsupported" || row.SkipReason != "app_only_unsupported" {
				t.Errorf("status row = enabled %v, skip reason %q, availability %+v; want disabled/app_only_unsupported",
					row.Enabled, row.SkipReason, row.Availability)
			}
		}
		if !found {
			t.Errorf("no status row for %s", name)
		}
	})

	t.Run("enabled", func(t *testing.T) {
		cfg := loadProfileTestConfig(t, tenant+"\ncollectors: {"+name+": {enabled: true}}\n")
		if !slices.Contains(profileTestRegistryNames(setupProfileTestTenant(t, cfg)), name) {
			t.Errorf("%s is not registered after enabled: true", name)
		}
	})
}
