package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/config"
)

const (
	collectorTenantA = "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
	collectorTenantB = "c98e5057-edde-4666-b301-186a01b4dc58"
)

// TestDefaultsResolveCollectorsEnabled: with no collectors config at all, every
// collector resolves to enabled with a zero interval meaning "use the
// collector's built-in default".
func TestDefaultsResolveCollectorsEnabled(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	enabled, interval := cfg.CollectorSettings("t1", "sign_ins")
	if !enabled {
		t.Errorf("collector with no config should default to enabled")
	}
	if interval != 0 {
		t.Errorf("interval = %v, want 0 (use built-in default)", interval)
	}
}

// TestGlobalCollectorDisable: collectors.<name>.enabled=false disables exactly
// that collector and leaves others enabled.
func TestGlobalCollectorDisable(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  sign_ins:
    enabled: false
  audit_logs:
    enabled: true
`
	cfg := mustLoad(t, y)
	if en, _ := cfg.CollectorSettings("t1", "sign_ins"); en {
		t.Errorf("sign_ins should be disabled")
	}
	if en, _ := cfg.CollectorSettings("t1", "audit_logs"); !en {
		t.Errorf("audit_logs should be enabled")
	}
	if en, _ := cfg.CollectorSettings("t1", "devices"); !en {
		t.Errorf("unconfigured collector should default to enabled")
	}
}

// TestGlobalCollectorInterval: collectors.<name>.interval decodes a duration
// string via CollectorSettings.
func TestGlobalCollectorInterval(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  sign_ins:
    interval: "10m"
`
	cfg := mustLoad(t, y)
	_, interval := cfg.CollectorSettings("t1", "sign_ins")
	if interval != 10*time.Minute {
		t.Errorf("interval = %v, want 10m", interval)
	}
}

// TestPerTenantOverrideWins: a per-tenant collector override wins over the
// global collector config.
func TestCollectorSourceResolution(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  entra.directory_audits:
    source: blob
  entra.provisioning:
    source: graph
tenants:
  - tenant_id: "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
    collectors:
      entra.directory_audits:
        source: graph
  - tenant_id: "c98e5057-edde-4666-b301-186a01b4dc58"
    collectors:
      entra.provisioning:
        source: blob
`
	cfg := mustLoad(t, y)
	// Default when nothing is set: graph.
	if got := cfg.CollectorSource(collectorTenantA, "entra.signins.interactive"); got != "graph" {
		t.Errorf("unset source = %q, want graph", got)
	}
	// Global blob, per-tenant override back to graph wins.
	if got := cfg.CollectorSource(collectorTenantA, "entra.directory_audits"); got != "graph" {
		t.Errorf("tenant A directory_audits = %q, want graph (override wins)", got)
	}
	// Global blob, no tenant override → blob.
	if got := cfg.CollectorSource("cccc", "entra.directory_audits"); got != "blob" {
		t.Errorf("tenant cccc directory_audits = %q, want blob (global)", got)
	}
	// Global graph, per-tenant override to blob wins.
	if got := cfg.CollectorSource(collectorTenantB, "entra.provisioning"); got != "blob" {
		t.Errorf("tenant B provisioning = %q, want blob (override wins)", got)
	}
	// Global graph, no override → graph.
	if got := cfg.CollectorSource(collectorTenantA, "entra.provisioning"); got != "graph" {
		t.Errorf("tenant A provisioning = %q, want graph", got)
	}
}

func TestPerTenantOverrideWins(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  sign_ins:
    enabled: true
    interval: "5m"
tenants:
  - tenant_id: "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
    collectors:
      sign_ins:
        enabled: false
  - tenant_id: "c98e5057-edde-4666-b301-186a01b4dc58"
    collectors:
      sign_ins:
        interval: "1m"
`
	cfg := mustLoad(t, y)
	// Tenant A disables the globally-enabled collector.
	if en, _ := cfg.CollectorSettings(collectorTenantA, "sign_ins"); en {
		t.Errorf("tenant A should have sign_ins disabled by override")
	}
	// Tenant B keeps it enabled but overrides the interval.
	en, interval := cfg.CollectorSettings(collectorTenantB, "sign_ins")
	if !en {
		t.Errorf("tenant B should keep sign_ins enabled")
	}
	if interval != 1*time.Minute {
		t.Errorf("tenant B interval = %v, want 1m override", interval)
	}
	// an unknown tenant falls back to the global config.
	_, gInterval := cfg.CollectorSettings("unknown", "sign_ins")
	if gInterval != 5*time.Minute {
		t.Errorf("unknown tenant interval = %v, want global 5m", gInterval)
	}
}

// TestCollectorNestedEnvKey: a collector name containing an underscore stays
// addressable via a G2O_ env var (the "__" nesting / single "_" preserved rule).
func TestCollectorNestedEnvKey(t *testing.T) {
	t.Setenv("G2O_COLLECTORS__SIGN_INS__ENABLED", "false")
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if en, _ := cfg.CollectorSettings("t1", "sign_ins"); en {
		t.Errorf("G2O_COLLECTORS__SIGN_INS__ENABLED=false should disable sign_ins")
	}
}

// TestAdminConfigDefaultsAndOverride: admin block defaults and YAML override.
func TestAdminConfigDefaultsAndOverride(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Admin.Addr != ":9090" {
		t.Errorf("default admin.addr = %q, want :9090", cfg.Admin.Addr)
	}
	if cfg.Admin.Enabled {
		t.Errorf("admin should be disabled by default")
	}
	cfg2 := mustLoad(t, "otlp:\n  protocol: stdout\nadmin:\n  enabled: true\n  addr: \":8181\"\n")
	if !cfg2.Admin.Enabled || cfg2.Admin.Addr != ":8181" {
		t.Errorf("admin override failed: %+v", cfg2.Admin)
	}
}

// TestCheckpointDirDefault: checkpoint_dir has a default and is overridable.
func TestCheckpointDirDefault(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CheckpointDir == "" {
		t.Errorf("checkpoint_dir should have a non-empty default")
	}
	cfg2 := mustLoad(t, "otlp:\n  protocol: stdout\ncheckpoint_dir: /var/lib/graph2otel\n")
	if cfg2.CheckpointDir != "/var/lib/graph2otel" {
		t.Errorf("checkpoint_dir override = %q", cfg2.CheckpointDir)
	}
}

// TestValidateRejectsSubSecondInterval: Validate rejects a positive interval
// under 1s (a likely mistake) but allows a zero interval (use built-in default).
func TestValidateRejectsSubSecondInterval(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  sign_ins:
    interval: "500ms"
`
	cfg := mustLoad(t, y)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Validate to reject a sub-1s interval")
	}
}

func TestValidateRejectsSubSecondPerTenantInterval(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
tenants:
  - tenant_id: "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
    collectors:
      sign_ins:
        interval: "10ms"
`
	cfg := mustLoad(t, y)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Validate to reject a sub-1s per-tenant interval")
	}
}

func TestValidateAllowsZeroAndAboveSecondInterval(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  sign_ins:
    interval: "1s"
  audit_logs:
    enabled: false
`
	cfg := mustLoad(t, y)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("1s interval and unset interval should validate: %v", err)
	}
}

// mustLoad writes y to a temp file, loads it, and fails on error.
// TestCollectorExplicitlyEnabled: the default-true state is NOT "explicitly
// enabled" (so a beta collector stays off), but an explicit enabled=true at the
// global or per-tenant layer IS, and an explicit false is not.
func TestCollectorExplicitlyEnabled(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  entra.recommendations:
    enabled: true
  entra.signin_activity:
    enabled: false
tenants:
  - tenant_id: "c98e5057-edde-4666-b301-186a01b4dc58"
    collectors:
      entra.signin_activity:
        enabled: true
`
	cfg := mustLoad(t, y)
	// Unconfigured collector: default-enabled, but NOT explicitly enabled.
	if cfg.CollectorExplicitlyEnabled("t1", "entra.recommendations_unset") {
		t.Error("unconfigured collector must not count as explicitly enabled")
	}
	// Globally explicit true.
	if !cfg.CollectorExplicitlyEnabled("t1", "entra.recommendations") {
		t.Error("global enabled=true should be explicitly enabled")
	}
	// Globally explicit false.
	if cfg.CollectorExplicitlyEnabled("t1", "entra.signin_activity") {
		t.Error("global enabled=false is not explicitly enabled")
	}
	// Per-tenant override flips it explicitly true for tenant B.
	if !cfg.CollectorExplicitlyEnabled(collectorTenantB, "entra.signin_activity") {
		t.Error("per-tenant enabled=true should be explicitly enabled for that tenant")
	}
}

func TestCollectorOverrideValidationRejectsUnknownNames(t *testing.T) {
	known := map[string]bool{
		"entra.directory_audits": true,
		"sample.bar":             true,
		"sample.baz":             true,
	}

	t.Run("global unique suggestion", func(t *testing.T) {
		cfg := config.Default()
		cfg.Collectors = map[string]config.CollectorConfig{
			"entra.directory_audit": {},
		}
		err := cfg.ValidateCollectorOverrides(known, nil, nil, nil)
		if err == nil {
			t.Fatal("ValidateCollectorOverrides accepted an unknown global collector")
		}
		for _, want := range []string{
			`collectors["entra.directory_audit"]`,
			`did you mean "entra.directory_audits"`,
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})

	t.Run("tenant ambiguous suggestion omitted", func(t *testing.T) {
		cfg := config.Default()
		cfg.Tenants = []config.TenantConfig{{
			TenantID: "example",
			Collectors: map[string]config.CollectorConfig{
				"sample.bat": {},
			},
		}}
		err := cfg.ValidateCollectorOverrides(known, nil, nil, nil)
		if err == nil {
			t.Fatal("ValidateCollectorOverrides accepted an unknown tenant collector")
		}
		if !strings.Contains(err.Error(), `tenants[0].collectors["sample.bat"]`) {
			t.Errorf("error %q does not contain the tenant collector path", err)
		}
		if strings.Contains(err.Error(), "did you mean") {
			t.Errorf("ambiguous nearest-name tie produced a suggestion: %q", err)
		}
	})
}

func TestCollectorOverrideValidationRejectsInvalidIntervals(t *testing.T) {
	cfg := config.Default()
	cfg.Tenants = []config.TenantConfig{{
		TenantID: "example",
		Collectors: map[string]config.CollectorConfig{
			"entra.directory_audits": {Interval: 500 * time.Millisecond},
		},
	}}
	err := cfg.ValidateCollectorOverrides(
		map[string]bool{"entra.directory_audits": true},
		map[string]bool{"entra.directory_audits": true},
		nil,
		nil,
	)
	if err == nil {
		t.Fatal("ValidateCollectorOverrides accepted a sub-second interval")
	}
	if !strings.Contains(err.Error(), `tenants[0].collectors["entra.directory_audits"].interval`) {
		t.Errorf("error %q does not contain the interval path", err)
	}
}

func TestCollectorOverrideValidationRejectsInvalidSources(t *testing.T) {
	known := map[string]bool{
		"entra.directory_audits": true,
		"intune.devices":         true,
	}
	switchable := map[string]bool{"entra.directory_audits": true}

	tests := []struct {
		name     string
		cfg      *config.Config
		wantPath string
	}{
		{
			name: "invalid spelling",
			cfg: &config.Config{Collectors: map[string]config.CollectorConfig{
				"entra.directory_audits": {Source: "secret-source-value"},
			}},
			wantPath: `collectors["entra.directory_audits"].source`,
		},
		{
			name: "inapplicable global graph",
			cfg: &config.Config{Collectors: map[string]config.CollectorConfig{
				"intune.devices": {Source: "graph"},
			}},
			wantPath: `collectors["intune.devices"].source`,
		},
		{
			name: "inapplicable tenant blob",
			cfg: &config.Config{Tenants: []config.TenantConfig{{
				TenantID: "example",
				Collectors: map[string]config.CollectorConfig{
					"intune.devices": {Source: "blob"},
				},
			}}},
			wantPath: `tenants[0].collectors["intune.devices"].source`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.ValidateCollectorOverrides(known, switchable, nil, nil)
			if err == nil {
				t.Fatalf("ValidateCollectorOverrides accepted %s", tt.name)
			}
			if !strings.Contains(err.Error(), tt.wantPath) {
				t.Errorf("error %q does not contain source path %q", err, tt.wantPath)
			}
			if strings.Contains(err.Error(), "secret-source-value") {
				t.Errorf("error exposed the rejected source value: %q", err)
			}
		})
	}
}

func TestCollectorOverrideValidationAllowsSwitchableSources(t *testing.T) {
	known := map[string]bool{"entra.directory_audits": true}
	switchable := map[string]bool{"entra.directory_audits": true}

	for _, source := range []string{"", "graph", "blob"} {
		cfg := &config.Config{Collectors: map[string]config.CollectorConfig{
			"entra.directory_audits": {Source: source},
		}}
		if err := cfg.ValidateCollectorOverrides(known, switchable, nil, nil); err != nil {
			t.Errorf("source %q rejected for switchable collector: %v", source, err)
		}
	}
}

func TestCollectorOverrideValidationReportsEnvironmentOrigin(t *testing.T) {
	t.Run("unknown collector", func(t *testing.T) {
		const variable = "G2O_COLLECTORS__ENTRA.DIRECTORY_AUDIT__ENABLED"
		t.Setenv(variable, "false")
		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		err = cfg.ValidateCollectorOverrides(
			map[string]bool{"entra.directory_audits": true},
			map[string]bool{"entra.directory_audits": true},
			nil,
			nil,
		)
		if err == nil {
			t.Fatal("ValidateCollectorOverrides accepted an unknown environment collector")
		}
		if !strings.Contains(err.Error(), variable) {
			t.Errorf("error %q does not name exact environment origin %s", err, variable)
		}
	})

	t.Run("invalid source", func(t *testing.T) {
		const (
			variable = "G2O_COLLECTORS__ENTRA.DIRECTORY_AUDITS__SOURCE"
			value    = "secret-source-value"
		)
		t.Setenv(variable, value)
		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		err = cfg.ValidateCollectorOverrides(
			map[string]bool{"entra.directory_audits": true},
			map[string]bool{"entra.directory_audits": true},
			nil,
			nil,
		)
		if err == nil {
			t.Fatal("ValidateCollectorOverrides accepted an invalid environment source")
		}
		if !strings.Contains(err.Error(), variable) {
			t.Errorf("error %q does not name exact environment origin %s", err, variable)
		}
		if strings.Contains(err.Error(), value) {
			t.Errorf("error exposed environment value for %s: %q", variable, err)
		}
	})
}

func mustLoad(t *testing.T, y string) *config.Config {
	t.Helper()
	p := writeTemp(t, y)
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func TestCollectorOverlapResolutionAndEnvPrecedence(t *testing.T) {
	const y = `
otlp:
  protocol: stdout
collectors:
  entra.signins.interactive:
    overlap: "5m"
  entra.directory_audits:
    overlap: "10m"
tenants:
  - tenant_id: "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
    collectors:
      entra.signins.interactive:
        overlap: "15m"
      entra.directory_audits:
        interval: "10m"
  - tenant_id: "c98e5057-edde-4666-b301-186a01b4dc58"
`
	t.Setenv("G2O_COLLECTORS__ENTRA.SIGNINS.NON_INTERACTIVE__OVERLAP", "7m")
	t.Setenv("G2O_COLLECTORS__ENTRA.DIRECTORY_AUDITS__OVERLAP", "20m")

	cfg := mustLoad(t, y)

	// Unset collector returns 0 (logpipeline falls back to 2h).
	if got := cfg.CollectorOverlap(collectorTenantA, "entra.signins.managed_identity"); got != 0 {
		t.Errorf("unset overlap = %v, want 0", got)
	}
	// Tenant override beats global YAML.
	if got := cfg.CollectorOverlap(collectorTenantA, "entra.signins.interactive"); got != 15*time.Minute {
		t.Errorf("tenant A interactive overlap = %v, want 15m", got)
	}
	// Tenant without override inherits global YAML.
	if got := cfg.CollectorOverlap(collectorTenantB, "entra.signins.interactive"); got != 5*time.Minute {
		t.Errorf("tenant B interactive overlap = %v, want global 5m", got)
	}
	// Env sets global overlap directly.
	if got := cfg.CollectorOverlap(collectorTenantB, "entra.signins.non_interactive"); got != 7*time.Minute {
		t.Errorf("env non_interactive overlap = %v, want 7m", got)
	}
	// Env overrides YAML global; tenant setting only interval still inherits global env overlap.
	if got := cfg.CollectorOverlap(collectorTenantA, "entra.directory_audits"); got != 20*time.Minute {
		t.Errorf("tenant A directory_audits overlap = %v, want global env 20m", got)
	}
}

func TestCollectorOverlapEnvInvalidDuration(t *testing.T) {
	const variable = "G2O_COLLECTORS__ENTRA.SIGNINS.INTERACTIVE__OVERLAP"
	t.Setenv(variable, "not-a-duration")
	_, err := config.Load("")
	if err == nil {
		t.Fatal("Load accepted invalid overlap duration from env")
	}
	if !strings.Contains(err.Error(), variable) {
		t.Errorf("error %q does not name %q", err, variable)
	}
}

func TestCollectorOverlapValidation(t *testing.T) {
	known := map[string]bool{
		"entra.signins.interactive":     true,
		"entra.signins.non_interactive": true,
		"entra.directory_audits":        true,
		"entra.users":                   true,
		"entra.provisioning":            true,
	}
	overlapOK := map[string]bool{
		"entra.signins.interactive":     true,
		"entra.signins.non_interactive": true,
		"entra.directory_audits":        true,
	}

	t.Run("accepts boundary durations 1m and 24h", func(t *testing.T) {
		const y = `
otlp:
  protocol: stdout
collectors:
  entra.signins.interactive:
    overlap: "1m"
  entra.directory_audits:
    overlap: "24h"
tenants:
  - tenant_id: "4b8c18bd-2f9f-4227-af55-9f1061cf9c32"
    collectors:
      entra.signins.non_interactive:
        overlap: "5m"
`
		cfg := mustLoad(t, y)
		if err := cfg.ValidateCollectorOverrides(known, nil, nil, overlapOK); err != nil {
			t.Fatalf("ValidateCollectorOverrides rejected valid boundary overlaps: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate rejected valid boundary overlaps: %v", err)
		}
	})

	for _, bad := range []string{"0s", "59s", "-5m", "24h1s", "25h"} {
		t.Run("rejects global out of range "+bad, func(t *testing.T) {
			y := "otlp:\n  protocol: stdout\ncollectors:\n  entra.signins.interactive:\n    overlap: " + bad + "\n"
			cfg := mustLoad(t, y)
			if err := cfg.ValidateCollectorOverrides(known, nil, nil, overlapOK); err == nil {
				t.Fatalf("ValidateCollectorOverrides accepted global overlap %s", bad)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted global overlap %s", bad)
			}
		})

		t.Run("rejects tenant out of range "+bad, func(t *testing.T) {
			y := "otlp:\n  protocol: stdout\ntenants:\n  - tenant_id: \"4b8c18bd-2f9f-4227-af55-9f1061cf9c32\"\n    collectors:\n      entra.directory_audits:\n        overlap: " + bad + "\n"
			cfg := mustLoad(t, y)
			if err := cfg.ValidateCollectorOverrides(known, nil, nil, overlapOK); err == nil {
				t.Fatalf("ValidateCollectorOverrides accepted tenant overlap %s", bad)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted tenant overlap %s", bad)
			}
		})
	}

	t.Run("rejects unsupported collector global and tenant", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			yaml     string
			wantPath string
		}{
			{
				name:     "global unsupported",
				yaml:     "otlp:\n  protocol: stdout\ncollectors:\n  entra.users:\n    overlap: 5m\n",
				wantPath: `collectors["entra.users"].overlap`,
			},
			{
				name:     "global unsupported zero duration",
				yaml:     "otlp:\n  protocol: stdout\ncollectors:\n  entra.provisioning:\n    overlap: 0s\n",
				wantPath: `collectors["entra.provisioning"].overlap`,
			},
			{
				name:     "tenant unsupported",
				yaml:     "otlp:\n  protocol: stdout\ntenants:\n  - tenant_id: \"4b8c18bd-2f9f-4227-af55-9f1061cf9c32\"\n    collectors:\n      entra.users:\n        overlap: 5m\n",
				wantPath: `tenants[0].collectors["entra.users"].overlap`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := mustLoad(t, tc.yaml)
				err := cfg.ValidateCollectorOverrides(known, nil, nil, overlapOK)
				if err == nil {
					t.Fatalf("ValidateCollectorOverrides accepted %s", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantPath) {
					t.Errorf("error %q does not name path %q", err, tc.wantPath)
				}
			})
		}
	})

	t.Run("reports exact env variable on unsupported collector and out of range", func(t *testing.T) {
		const unsupportedVar = "G2O_COLLECTORS__ENTRA.USERS__OVERLAP"
		t.Setenv(unsupportedVar, "5m")
		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		err = cfg.ValidateCollectorOverrides(known, nil, nil, overlapOK)
		if err == nil || !strings.Contains(err.Error(), unsupportedVar) {
			t.Fatalf("error = %v, want exact env var %s", err, unsupportedVar)
		}
	})
}
