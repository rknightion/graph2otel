package graph2otel_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/config"
)

var (
	livenessProbe = regexp.MustCompile(
		`(?m)^ {10}livenessProbe:\n {12}httpGet:\n {14}path: /healthz\n {14}port: admin$`,
	)
	readinessProbe = regexp.MustCompile(
		`(?m)^ {10}readinessProbe:\n {12}httpGet:\n {14}path: /readyz\n {14}port: admin$`,
	)
	adminPort = regexp.MustCompile(
		`(?m)^ {10}ports:\n {12}- name: admin\n {14}containerPort: [0-9]+$`,
	)
)

func TestDeploymentRendersDistinctLivenessAndReadinessEndpoints(t *testing.T) {
	rendered := renderChart(t)

	assertMatchCount(t, rendered, "liveness /healthz probe", livenessProbe, 1)
	assertMatchCount(t, rendered, "readiness /readyz probe", readinessProbe, 1)
	assertMatchCount(t, rendered, "admin port", adminPort, 1)
}

func TestDeploymentOmitsAdminSurfaceWhenDisabled(t *testing.T) {
	rendered := renderChart(t, "--set", "config.admin.enabled=false")

	assertMatchCount(t, rendered, "liveness probe", livenessProbe, 0)
	assertMatchCount(t, rendered, "readiness probe", readinessProbe, 0)
	assertMatchCount(t, rendered, "admin port", adminPort, 0)
}

func TestCallNotificationHelmExposure(t *testing.T) {
	baseline := string(renderChart(t))
	if strings.Contains(baseline, "kind: Service\n") || strings.Contains(baseline, "name: callnotify") {
		t.Fatal("default chart exposes the call notification listener")
	}
	args := []string{"--set", "config.call_notifications.enabled=true", "--set-string", "config.call_notifications.addr=:8443"}
	enabled := string(renderChart(t, args...))
	if !strings.Contains(enabled, "type: ClusterIP") || !strings.Contains(enabled, "targetPort: callnotify") ||
		!strings.Contains(enabled, "containerPort: 8443") || strings.Contains(enabled, "kind: Ingress\n") ||
		strings.Contains(enabled, "targetPort: admin") {
		t.Fatal("enabled chart must expose only the dedicated HTTPS port through its ClusterIP Service")
	}
	for _, flag := range []string{"replicaCount=2", "config.admin.addr=:8443"} {
		command := append([]string{"template", "test", "."}, args...)
		if _, err := runHelm(t, append(command, "--set", flag)...); err == nil {
			t.Errorf("enabled chart accepted unsafe override %s", flag)
		}
	}
	if _, err := runHelm(t, "template", "test", ".", "--set", "config.tenants[0].tenant_id=00000000-0000-0000-0000-000000000000",
		"--set", "config.tenants[0].call_notification_client_state=synthetic-inline"); err == nil {
		t.Fatal("chart accepted an inline notification secret")
	}
}

func TestHelmRejectsTypoHeavyValues(t *testing.T) {
	typos := []string{"ena" + "beld", "log_lee" + "vl", "proto" + "cool", "sor" + "uce"}
	values := writeValues(t, fmt.Sprintf(`persistence:
  %s: true
config:
  %s: debug
  otlp:
    %s: grpc
  collectors:
    entra.users:
      %s: blob
`, typos[0], typos[1], typos[2], typos[3]))

	for _, command := range []string{"lint", "template"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command}
			if command == "template" {
				args = append(args, "test")
			}
			args = append(args, ".", "-f", values)

			output, err := runHelm(t, args...)
			if err == nil {
				t.Fatalf("helm %s accepted typo-heavy values:\n%s", command, output)
			}
			for _, typo := range typos {
				if !strings.Contains(string(output), typo) {
					t.Errorf("helm %s diagnostic does not name %q:\n%s", command, typo, output)
				}
			}
		})
	}
}

func TestHelmAcceptsExtensionMapsAndCollectorOverrides(t *testing.T) {
	values := writeValues(t, `serviceAccount:
  annotations:
    example.net/workload: graph2otel
podAnnotations:
  example.net/restarted-at: now
podLabels:
  example.net/team: security
config:
  profiling:
    pyroscope:
      tags:
        region: eu-west
        cost-center: secops
  collectors:
    entra.directory_audits:
      enabled: true
      interval: 10m
      source: blob
    teams.call_records:
      enabled: true
      interval: 5m
  tenants:
    - tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: ""
      collectors:
        entra.users:
          enabled: false
          interval: 30m
      teams:
        geoip:
          asn_db: /etc/graph2otel/geoip/asn.mmdb
          city_db: /etc/graph2otel/geoip/city.mmdb
extraVolumes:
  - name: teams-geoip
    persistentVolumeClaim:
      claimName: local-mmdb
extraVolumeMounts:
  - name: teams-geoip
    mountPath: /etc/graph2otel/geoip
    readOnly: true
`)

	for _, command := range []string{"lint", "template"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command}
			if command == "template" {
				args = append(args, "test")
			}
			args = append(args, ".", "-f", values)
			output, err := runHelm(t, args...)
			if err != nil {
				t.Fatalf("helm %s rejected valid extension maps, collector overrides or GeoIP: %v\n%s",
					command, err, output)
			}
			if command == "template" {
				for _, want := range []string{
					"asn_db: /etc/graph2otel/geoip/asn.mmdb", "city_db: /etc/graph2otel/geoip/city.mmdb",
					"mountPath: /etc/graph2otel/geoip", "claimName: local-mmdb",
				} {
					if !strings.Contains(string(output), want) {
						t.Errorf("helm template did not render %q", want)
					}
				}
			}
		})
	}
}

func TestHelmRejectsUnknownCollectorNameAndSource(t *testing.T) {
	tests := []struct {
		name       string
		values     string
		diagnostic string
	}{
		{
			name: "unknown collector",
			values: `config:
  collectors:
    entra.usres:
      enabled: true
`,
			diagnostic: "entra.usres",
		},
		{
			name: "unknown source",
			values: `config:
  collectors:
    entra.directory_audits:
      source: bolb
`,
			diagnostic: "/config/collectors/entra.directory_audits/source",
		},
		{
			name: "source on non-switchable collector",
			values: `config:
  collectors:
    entra.users:
      source: blob
`,
			diagnostic: "/config/collectors/entra.users",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := writeValues(t, test.values)
			for _, command := range []string{"lint", "template"} {
				t.Run(command, func(t *testing.T) {
					args := []string{command}
					if command == "template" {
						args = append(args, "test")
					}
					args = append(args, ".", "-f", values)
					output, err := runHelm(t, args...)
					if err == nil {
						t.Fatalf("helm %s accepted invalid collector override:\n%s", command, output)
					}
					if !strings.Contains(string(output), test.diagnostic) {
						t.Errorf("helm %s diagnostic does not name %q:\n%s",
							command, test.diagnostic, output)
					}
				})
			}
		})
	}
}

func TestConfigSchemaMatchesApplicationConfigAndClosesFixedObjects(t *testing.T) {
	schema := loadValuesSchema(t)
	configSchema := schemaObject(t, schema, "properties", "config")

	assertConfigSchema(t, configSchema, reflect.TypeOf(config.Config{}), "config")
}

func TestHelmCostConfigRequiresCompleteOperatorSuppliedRates(t *testing.T) {
	valid := writeValues(t, `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: internal-finops
    effective_at: "2026-07-26T00:00:00Z"
    period: 720h
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
    budget_microunits: 0
`)
	if output, err := runHelm(t, "template", "test", ".", "-f", valid); err != nil {
		t.Fatalf("helm template rejected complete cost config with explicit zero rates: %v\n%s",
			err, output)
	}

	tests := []struct {
		name       string
		values     string
		diagnostic string
	}{
		{
			name: "lowercase currency",
			values: `config:
  cost:
    enabled: true
    currency: gbp
`,
			diagnostic: "currency",
		},
		{
			name: "omitted source record rate",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: internal-finops
    effective_at: "2026-07-26T00:00:00Z"
`,
			diagnostic: "source_record_microunits",
		},
		{
			name: "blank version",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: " "
    source: internal-finops
    effective_at: "2026-07-26T00:00:00Z"
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
`,
			diagnostic: "version",
		},
		{
			name: "blank source",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: " "
    effective_at: "2026-07-26T00:00:00Z"
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
`,
			diagnostic: "source",
		},
		{
			name: "invalid effective timestamp",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: internal-finops
    effective_at: "2026-07-26"
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
`,
			diagnostic: "effective_at",
		},
		{
			name: "zero period",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: internal-finops
    effective_at: "2026-07-26T00:00:00Z"
    period: 0s
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
`,
			diagnostic: "period",
		},
		{
			name: "malformed period",
			values: `config:
  cost:
    enabled: true
    currency: GBP
    version: ops-2026-07
    source: internal-finops
    effective_at: "2026-07-26T00:00:00Z"
    period: bogus
    rates:
      source_record_microunits: 0
      metric_point_microunits: 0
      log_record_microunits: 0
      transmitted_payload_byte_microunits: 0
`,
			diagnostic: "period",
		},
		{
			name: "negative metric point rate",
			values: `config:
  cost:
    rates:
      metric_point_microunits: -1
`,
			diagnostic: "metric_point_microunits",
		},
		{
			name: "negative budget",
			values: `config:
  cost:
    budget_microunits: -1
`,
			diagnostic: "budget_microunits",
		},
		{
			name: "rate beyond exact Helm integer range",
			values: `config:
  cost:
    rates:
      source_record_microunits: 9007199254740992
`,
			diagnostic: "source_record_microunits",
		},
		{
			name: "budget beyond exact Helm integer range",
			values: `config:
  cost:
    budget_microunits: 9007199254740992
`,
			diagnostic: "budget_microunits",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := writeValues(t, test.values)
			output, err := runHelm(t, "template", "test", ".", "-f", values)
			if err == nil {
				t.Fatalf("helm template accepted invalid cost config:\n%s", output)
			}
			if !strings.Contains(string(output), test.diagnostic) {
				t.Errorf("helm diagnostic does not identify %q:\n%s", test.diagnostic, output)
			}
		})
	}
}

func TestHelmPreservesMaximumExactCostInteger(t *testing.T) {
	values := writeValues(t, `config:
  cost:
    rates:
      source_record_microunits: 9007199254740991
    budget_microunits: 9007199254740991
`)
	rendered, err := runHelm(t, "template", "test", ".", "-f", values)
	if err != nil {
		t.Fatalf("helm template exact maximum cost integer: %v\n%s", err, rendered)
	}
	if got := strings.Count(string(rendered), "9007199254740991"); got != 2 {
		t.Fatalf("rendered exact maximum cost integer %d times, want 2:\n%s", got, rendered)
	}
}

func TestGeneratedReadmeDocumentsNullableCostRatesAsIntegers(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read generated chart README: %v", err)
	}

	for _, rate := range []string{
		"source_record_microunits",
		"metric_point_microunits",
		"log_record_microunits",
		"transmitted_payload_byte_microunits",
	} {
		want := "| config.cost.rates." + rate + " | integer\\|null | `nil` |"
		if !strings.Contains(string(readme), want) {
			t.Errorf("generated README does not document %s as integer|null with a null default",
				rate)
		}
	}
}

func TestCollectorOverrideSchemaHasBoundedNamesAndSourceEnum(t *testing.T) {
	schema := loadValuesSchema(t)
	definitions := schemaObject(t, schema, "definitions")
	override := schemaObject(t, definitions, "collectorOverride")
	assertCollectorOverrideProperties(t, override, []string{"enabled", "interval"})

	const (
		overlapOverride      = "overlapCollectorOverride"
		graphOverride        = "sourceSwitchableCollectorOverride"
		graphOverlapOverride = "sourceSwitchableOverlapCollectorOverride"
		diagnosticOverride   = "diagnosticCollectorOverride"
	)
	assertCollectorOverrideProperties(
		t,
		schemaObject(t, definitions, overlapOverride),
		[]string{"enabled", "interval", "overlap"},
	)
	for _, row := range []struct {
		definition string
		props      []string
		sources    []string
	}{
		{graphOverride, []string{"enabled", "interval", "source"}, []string{"graph", "blob", "eventhub"}},
		{graphOverlapOverride, []string{"enabled", "interval", "overlap", "source"}, []string{"graph", "blob", "eventhub"}},
		{diagnosticOverride, []string{"enabled", "interval", "source"}, []string{"blob", "eventhub"}},
	} {
		definition := schemaObject(t, definitions, row.definition)
		assertCollectorOverrideProperties(t, definition, row.props)
		source := schemaObject(t, definition, "properties", "source")
		if got := schemaStrings(t, source, "enum"); !slices.Equal(got, row.sources) {
			t.Errorf("%s source enum = %v, want %v", row.definition, got, row.sources)
		}
	}

	overrides := schemaObject(t, definitions, "collectorOverrides")
	if got := schemaRef(t, overrides, "propertyNames"); got != "#/definitions/collectorName" {
		t.Errorf("collector overrides propertyNames ref = %q, want collectorName", got)
	}
	if got := schemaRef(t, overrides, "additionalProperties"); got != "#/definitions/collectorOverride" {
		t.Errorf("collector overrides additionalProperties ref = %q, want collectorOverride", got)
	}
	specialProperties := schemaObject(t, overrides, "properties")
	var gotSwitchable, gotOverlap []string
	for name := range specialProperties {
		switch got := schemaRef(t, specialProperties, name); got {
		case "#/definitions/" + graphOverride:
			gotSwitchable = append(gotSwitchable, name)
		case "#/definitions/" + graphOverlapOverride:
			gotSwitchable = append(gotSwitchable, name)
			gotOverlap = append(gotOverlap, name)
		case "#/definitions/" + overlapOverride:
			gotOverlap = append(gotOverlap, name)
		case "#/definitions/" + diagnosticOverride:
			// The full diagnostic name set is checked against the runtime
			// registry by TestHelmCollectorSchemaMatchesRuntimeInventory.
		default:
			t.Errorf("collector override %q ref = %q, want a known collector override definition", name, got)
		}
	}
	if got := schemaRef(t, specialProperties, "defender.email_post_delivery"); got != "#/definitions/"+diagnosticOverride {
		t.Errorf("post-delivery source ref = %q, want %s", got, diagnosticOverride)
	}
	slices.Sort(gotSwitchable)
	if want := []string{
		"entra.directory_audits",
		"entra.provisioning",
		"entra.risk_detections",
	}; !slices.Equal(gotSwitchable, want) {
		t.Errorf("source-switchable collector names = %v, want %v", gotSwitchable, want)
	}
	slices.Sort(gotOverlap)
	if want := []string{
		"entra.directory_audits",
		"entra.signins.interactive",
		"entra.signins.managed_identity",
		"entra.signins.non_interactive",
		"entra.signins.service_principal",
	}; !slices.Equal(gotOverlap, want) {
		t.Errorf("overlap-configurable collector names = %v, want %v", gotOverlap, want)
	}

	names := schemaObject(t, definitions, "collectorName")
	gotNames := schemaStrings(t, names, "enum")
	if len(gotNames) != 183 {
		t.Fatalf("collector name inventory has %d entries, want 183", len(gotNames))
	}
	if !slices.IsSorted(gotNames) {
		t.Error("collector name inventory is not sorted")
	}
	for i := 1; i < len(gotNames); i++ {
		if gotNames[i] == gotNames[i-1] {
			t.Errorf("collector name inventory contains duplicate %q", gotNames[i])
		}
	}
	for _, name := range []string{
		"defender.vulnerabilities",
		"entra.users",
		"graph2otel.blob_categories",
		"intune.devices",
		"m365.activity",
		"mdca.discovery_parse",
		"purview.sensitivity_labels",
		"teams.call_records",
		"teams.sip_devices",
		"teams.voice_apps",
	} {
		if _, found := slices.BinarySearch(gotNames, name); !found {
			t.Errorf("collector name inventory is missing %q", name)
		}
	}
}

func TestHelmAllowsOverlapOnlyOnSupportedCollectors(t *testing.T) {
	valid := writeValues(t, `config:
  collectors:
    entra.signins.interactive:
      overlap: 5m
    entra.signins.non_interactive:
      enabled: true
      overlap: 5m
    entra.signins.service_principal:
      enabled: true
      overlap: 10m
    entra.signins.managed_identity:
      enabled: true
      overlap: 15m
    entra.directory_audits:
      overlap: 5m
      source: graph
  tenants:
    - tenant_id: 00000000-0000-0000-0000-000000000000
      collectors:
        entra.signins.interactive:
          overlap: 20m
`)
	for _, command := range []string{"lint", "template"} {
		t.Run("valid/"+command, func(t *testing.T) {
			args := []string{command}
			if command == "template" {
				args = append(args, "test")
			}
			args = append(args, ".", "-f", valid)
			output, err := runHelm(t, args...)
			if err != nil {
				t.Fatalf("helm %s rejected valid overlap config: %v\n%s", command, err, output)
			}
			if command == "template" && !strings.Contains(string(output), "overlap: 20m") {
				t.Errorf("helm template dropped tenant overlap override:\n%s", output)
			}
		})
	}

	for _, rejected := range []struct {
		name       string
		collector  string
		diagnostic string
	}{
		{"snapshot collector", "entra.users", "/config/collectors/entra.users"},
		{"source-switchable non-overlap collector", "entra.provisioning", "/config/collectors/entra.provisioning"},
		{"diagnostic sign-in blob collector", "entra.signins.non_interactive.blob", "/config/collectors/entra.signins.non_interactive.blob"},
	} {
		t.Run("reject/"+rejected.name, func(t *testing.T) {
			values := writeValues(t, fmt.Sprintf(`config:
  collectors:
    %s:
      overlap: 5m
`, rejected.collector))
			for _, command := range []string{"lint", "template"} {
				args := []string{command}
				if command == "template" {
					args = append(args, "test")
				}
				args = append(args, ".", "-f", values)
				output, err := runHelm(t, args...)
				if err == nil {
					t.Fatalf("helm %s accepted overlap on unsupported collector %s:\n%s", command, rejected.collector, output)
				}
				if !strings.Contains(string(output), rejected.diagnostic) {
					t.Errorf("helm %s diagnostic does not name %q:\n%s", command, rejected.diagnostic, output)
				}
			}
		})
	}
}

func TestHelmComposesTeamsSitesAndVAACFileSettings(t *testing.T) {
	const settings = `config:
  tenants:
    - tenant_id: "00000000-0000-0000-0000-000000000001"
      collectors:
        teams.voice_apps:
          enabled: true
        teams.sip_devices:
          enabled: true
      teams:
        sites_file: /synthetic/sites.csv
        internal_domains: [example.test]
        vaac:
          enabled: true
          username_file: /synthetic/username
          password_file: /synthetic/password
        admin_api:
          enabled: true
`
	rendered, err := runHelm(t, "template", "test", ".", "-f", writeValues(t, settings))
	if err != nil {
		t.Fatalf("helm template rejected combined Teams settings: %v\n%s", err, rendered)
	}
	for _, field := range []string{"sites_file:", "internal_domains:", "vaac:", "username_file:", "password_file:", "admin_api:", "teams.voice_apps:", "teams.sip_devices:"} {
		if !strings.Contains(string(rendered), field) {
			t.Errorf("helm template dropped %s", field)
		}
	}
	invalid := settings + "          password: synthetic-plaintext\n"
	output, err := runHelm(t, "template", "test", ".", "-f", writeValues(t, invalid))
	if err == nil || !strings.Contains(string(output), "password") {
		t.Fatal("helm template did not reject inline VAAC password key")
	}
	badAdmin := strings.Replace(settings, "        admin_api:\n          enabled: true\n", "        admin_api:\n          enabled: true\n          base_url: https://example.test\n", 1)
	output, err = runHelm(t, "template", "test", ".", "-f", writeValues(t, badAdmin))
	if err == nil || !strings.Contains(string(output), "base_url") {
		t.Fatal("helm template did not reject an unknown admin_api key")
	}
}

func TestSchemaRequiresHyphenatedTenantDirectoryGUID(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed; schema contract is exercised by the Helm CI job")
	}

	validArgs := []string{
		"template", "test", ".",
		"--set-string", "config.tenants[0].tenant_id=4B8C18BD-2F9F-4227-AF55-9F1061CF9C32",
	}
	if rendered, err := exec.Command(helm, validArgs...).CombinedOutput(); err != nil {
		t.Fatalf("helm template rejected an uppercase hyphenated directory GUID: %v\n%s", err, rendered)
	}

	invalidArgs := []string{
		"template", "test", ".",
		"--set-string", "config.tenants[0].tenant_id=contoso.onmicrosoft.com",
	}
	rendered, err := exec.Command(helm, invalidArgs...).CombinedOutput()
	if err == nil {
		t.Fatal("helm template accepted a verified domain as config.tenants[0].tenant_id")
	}
	if !strings.Contains(string(rendered), "tenant_id") {
		t.Fatalf("helm schema error does not identify tenant_id:\n%s", rendered)
	}

	missingArgs := []string{
		"template", "test", ".",
		"--set-json", `config.tenants=[{"client_id":""}]`,
	}
	rendered, err = exec.Command(helm, missingArgs...).CombinedOutput()
	if err == nil {
		t.Fatal("helm template accepted a config.tenants item with no tenant_id")
	}
	if !strings.Contains(string(rendered), "tenant_id") {
		t.Fatalf("helm schema error does not identify missing tenant_id:\n%s", rendered)
	}
}

func renderChart(t *testing.T, args ...string) []byte {
	t.Helper()

	helmArgs := append([]string{"template", "test", "."}, args...)
	rendered, err := runHelm(t, helmArgs...)
	if err != nil {
		t.Fatalf("helm template %v: %v\n%s", args, err, rendered)
	}
	return rendered
}

func runHelm(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed; rendered chart contract is exercised by the Helm CI job")
	}
	return exec.Command(helm, args...).CombinedOutput()
}

func writeValues(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write Helm values: %v", err)
	}
	return path
}

func loadValuesSchema(t *testing.T) map[string]any {
	t.Helper()

	raw, err := os.ReadFile("values.schema.json")
	if err != nil {
		t.Fatalf("read values schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("decode values schema: %v", err)
	}
	return schema
}

func assertConfigSchema(
	t *testing.T,
	node map[string]any,
	goType reflect.Type,
	path string,
) {
	t.Helper()

	for goType.Kind() == reflect.Pointer {
		goType = goType.Elem()
	}
	switch goType.Kind() {
	case reflect.Struct:
		if goType.PkgPath() == "time" && goType.Name() == "Duration" {
			return
		}
		if additional, ok := node["additionalProperties"].(bool); !ok || additional {
			t.Errorf("%s must set additionalProperties=false", path)
		}
		properties := schemaObject(t, node, "properties")
		want := make([]string, 0, goType.NumField())
		for i := 0; i < goType.NumField(); i++ {
			field := goType.Field(i)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "" || name == "-" {
				continue
			}
			want = append(want, name)
			child, ok := properties[name].(map[string]any)
			if !ok {
				t.Errorf("%s schema is missing application key %q", path, name)
				continue
			}
			assertConfigSchema(t, child, field.Type, path+"."+name)
		}
		slices.Sort(want)
		got := make([]string, 0, len(properties))
		for name := range properties {
			got = append(got, name)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s properties = %v, want application keys %v", path, got, want)
		}
	case reflect.Slice:
		assertConfigSchema(t, schemaObject(t, node, "items"), goType.Elem(), path+"[]")
	case reflect.Map:
		switch goType.Elem() {
		case reflect.TypeOf(config.CollectorConfig{}):
			if got, _ := node["$ref"].(string); got != "#/definitions/collectorOverrides" {
				t.Errorf("%s ref = %q, want collectorOverrides", path, got)
			}
		default:
			additional := schemaObject(t, node, "additionalProperties")
			if got, _ := additional["type"].(string); got != "string" {
				t.Errorf("%s free-form values type = %q, want string", path, got)
			}
		}
	}
}

func assertCollectorOverrideProperties(t *testing.T, node map[string]any, want []string) {
	t.Helper()

	if additional, ok := node["additionalProperties"].(bool); !ok || additional {
		t.Error("collector override must set additionalProperties=false")
	}
	properties := schemaObject(t, node, "properties")
	got := make([]string, 0, len(properties))
	for name := range properties {
		got = append(got, name)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("collector override properties = %v, want %v", got, want)
	}
}

func schemaObject(t *testing.T, node map[string]any, keys ...string) map[string]any {
	t.Helper()

	current := node
	for _, key := range keys {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("schema path %q is not an object", strings.Join(keys, "."))
		}
		current = next
	}
	return current
}

func schemaRef(t *testing.T, node map[string]any, key string) string {
	t.Helper()

	ref, ok := schemaObject(t, node, key)["$ref"].(string)
	if !ok {
		t.Fatalf("schema key %q has no $ref", key)
	}
	return ref
}

func schemaStrings(t *testing.T, node map[string]any, key string) []string {
	t.Helper()

	values, ok := node[key].([]any)
	if !ok {
		t.Fatalf("schema key %q is not an array", key)
	}
	result := make([]string, len(values))
	for i, value := range values {
		var ok bool
		result[i], ok = value.(string)
		if !ok {
			t.Fatalf("schema %s[%d] = %T, want string", key, i, value)
		}
	}
	return result
}

func assertMatchCount(
	t *testing.T,
	rendered []byte,
	name string,
	pattern *regexp.Regexp,
	want int,
) {
	t.Helper()

	if got := len(pattern.FindAll(rendered, -1)); got != want {
		t.Errorf("%s count = %d, want %d", name, got, want)
	}
}
