// Package archtest enforces graph2otel's package layering and dependency
// boundaries as fast AST import checks alongside internal/semconv's
// bare-literal attribute gate.
package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/repotest"
)

const modulePrefix = "github.com/rknightion/graph2otel/"

type goFile struct {
	rel     string // slash-separated path relative to repo root
	pkg     string // slash-separated package dir relative to repo root
	isTest  bool
	imports []string
}

func loadGoFiles(t *testing.T, dirs ...string) []goFile {
	t.Helper()
	root, err := repotest.Root()
	if err != nil {
		t.Fatalf("repotest.Root: %v", err)
	}
	fset := token.NewFileSet()
	var out []goFile
	for _, dir := range dirs {
		absDir := filepath.Join(root, dir)
		walkErr := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			parsed, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			imps := make([]string, 0, len(parsed.Imports))
			for _, im := range parsed.Imports {
				imps = append(imps, strings.Trim(im.Path.Value, `"`))
			}
			out = append(out, goFile{
				rel:     rel,
				pkg:     filepath.ToSlash(filepath.Dir(rel)),
				isTest:  strings.HasSuffix(rel, "_test.go"),
				imports: imps,
			})
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", dir, walkErr)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no Go files found under %v", dirs)
	}
	return out
}

func internalTarget(imp string) (string, bool) {
	if !strings.HasPrefix(imp, modulePrefix) {
		return "", false
	}
	return strings.TrimPrefix(imp, modulePrefix), true
}

// TestOTelSDKBoundary enforces that internal/telemetry is the sole owner of the
// OpenTelemetry metric/log SDKs and exporters, and that collectors emit signals
// only through internal/telemetry rather than importing OTel packages directly.
func TestOTelSDKBoundary(t *testing.T) {
	files := loadGoFiles(t, "cmd", "internal")
	for _, f := range files {
		if f.isTest {
			continue
		}
		for _, imp := range f.imports {
			isSDKOrExporter := strings.HasPrefix(imp, "go.opentelemetry.io/otel/sdk") ||
				strings.HasPrefix(imp, "go.opentelemetry.io/otel/exporters")
			if isSDKOrExporter && f.pkg != "internal/telemetry" && f.pkg != "internal/telemetrytest" {
				t.Errorf("%s: OTel SDK/exporter import %q is restricted to internal/telemetry", f.rel, imp)
			}
			if (f.pkg == "internal/collectors" || strings.HasPrefix(f.pkg, "internal/collectors/")) &&
				(imp == "go.opentelemetry.io/otel" || strings.HasPrefix(imp, "go.opentelemetry.io/otel/")) {
				t.Errorf("%s: collector imports %q directly - emit through internal/telemetry instead", f.rel, imp)
			}
		}
	}
}

// TestMSGraphSDKConfinement enforces AGENTS.md's Raw REST rule: msgraph-sdk-go
// stays confined to internal/graphclient and internal/license (the single
// subscribedSkus compatibility adapter), never leaking into collectors or
// other packages.
func TestMSGraphSDKConfinement(t *testing.T) {
	allowed := map[string]bool{
		"internal/graphclient": true,
		"internal/license":     true,
	}
	for _, f := range loadGoFiles(t, "cmd", "internal") {
		if f.isTest {
			continue
		}
		for _, imp := range f.imports {
			if imp == "github.com/microsoftgraph/msgraph-sdk-go" ||
				strings.HasPrefix(imp, "github.com/microsoftgraph/msgraph-sdk-go/") {
				if !allowed[f.pkg] {
					t.Errorf("%s: msgraph-sdk-go import %q outside internal/graphclient or internal/license", f.rel, imp)
				}
			}
		}
	}
}

// TestInfrastructureAdapterConfinement keeps credential acquisition, config
// loading and continuous profiling behind their single owning packages.
func TestInfrastructureAdapterConfinement(t *testing.T) {
	for _, f := range loadGoFiles(t, "cmd", "internal") {
		if f.isTest {
			continue
		}
		for _, imp := range f.imports {
			if (imp == "github.com/Azure/azure-sdk-for-go/sdk/azidentity" ||
				strings.HasPrefix(imp, "github.com/Azure/azure-sdk-for-go/sdk/azidentity/")) &&
				f.pkg != "internal/auth" {
				t.Errorf("%s: azidentity import %q is confined to internal/auth", f.rel, imp)
			}
			if strings.HasPrefix(imp, "github.com/knadh/koanf") && f.pkg != "internal/config" {
				t.Errorf("%s: koanf import %q is confined to internal/config", f.rel, imp)
			}
			if (imp == "github.com/grafana/pyroscope-go" ||
				strings.HasPrefix(imp, "github.com/grafana/pyroscope-go/")) &&
				f.pkg != "internal/profiling" {
				t.Errorf("%s: pyroscope-go import %q is confined to internal/profiling", f.rel, imp)
			}
		}
	}
}

// TestLeafPackageIsolation ensures foundational contract packages have zero
// internal dependencies and internal/telemetry depends only on semconv packages.
func TestLeafPackageIsolation(t *testing.T) {
	leafPackages := map[string]bool{
		"internal/armclient":              true,
		"internal/checkpoint":             true,
		"internal/defender/productstatus": true,
		"internal/exofanout":              true,
		"internal/profile":                true,
		"internal/recordoutcome":          true,
		"internal/repotest":               true,
		"internal/ringbuf":                true,
		"internal/semconv":                true,
		"internal/telemetry/semconv":      true,
		"internal/tvm":                    true,
		"internal/vaacclient":             true,
		"internal/version":                true,
	}
	telemetryAllowed := map[string]bool{
		"internal/semconv":           true,
		"internal/telemetry/semconv": true,
	}

	for _, f := range loadGoFiles(t, "internal") {
		if f.isTest {
			continue
		}
		for _, imp := range f.imports {
			target, ok := internalTarget(imp)
			if !ok {
				continue
			}
			if leafPackages[f.pkg] {
				t.Errorf("%s: leaf package %s must not import internal package %q", f.rel, f.pkg, target)
			}
			if f.pkg == "internal/telemetry" && !telemetryAllowed[target] {
				t.Errorf("%s: internal/telemetry must not depend on higher-layer package %q", f.rel, target)
			}
		}
	}
}

// TestCollectorLayerBoundaries enforces that collectors stay decoupled from
// process-level wiring (config, auth, admin, profiling, annotations, eventhub)
// and never import collector packages from a different domain.
func TestCollectorLayerBoundaries(t *testing.T) {
	forbidden := map[string]bool{
		"internal/admin":            true,
		"internal/adminhttp":        true,
		"internal/annotations":      true,
		"internal/auth":             true,
		"internal/callnotify":       true,
		"internal/collectordoc":     true,
		"internal/config":           true,
		"internal/eventhubpipeline": true,
		"internal/profiling":        true,
		"internal/signalcapture":    true,
		"internal/signalcatalog":    true,
		"internal/startupevent":     true,
	}

	for _, f := range loadGoFiles(t, "internal/collectors") {
		if f.isTest {
			continue
		}
		srcDomain := collectorDomain(f.pkg)
		for _, imp := range f.imports {
			target, ok := internalTarget(imp)
			if !ok {
				continue
			}
			if forbidden[target] {
				t.Errorf("%s: collector must not import process/operator package %q", f.rel, target)
			}
			if srcDomain != "" {
				if dstDomain := collectorDomain(target); dstDomain != "" && dstDomain != srcDomain {
					t.Errorf("%s: collector in domain %q must not import collector package %q from domain %q",
						f.rel, srcDomain, target, dstDomain)
				}
			}
		}
	}
}

func collectorDomain(pkg string) string {
	rest, ok := strings.CutPrefix(pkg, "internal/collectors/")
	if !ok || rest == "" {
		return ""
	}
	domain, _, _ := strings.Cut(rest, "/")
	return domain
}

// TestClientEngineAndAdminBoundaries keeps source clients, ingest engines and
// the read-only admin surface cleanly layered below the composition root.
func TestClientEngineAndAdminBoundaries(t *testing.T) {
	clientAndEngineForbidden := map[string]bool{
		"internal/admin":       true,
		"internal/annotations": true,
		"internal/config":      true,
		"internal/profiling":   true,
	}
	adminForbidden := map[string]bool{
		"internal/auth": true,
	}

	for _, f := range loadGoFiles(t, "internal") {
		if f.isTest {
			continue
		}
		isClientOrEngine := strings.HasSuffix(f.pkg, "client") ||
			strings.HasSuffix(f.pkg, "pipeline") ||
			f.pkg == "internal/exportjob"
		isAdmin := f.pkg == "internal/admin" || f.pkg == "internal/adminhttp"

		for _, imp := range f.imports {
			target, ok := internalTarget(imp)
			if !ok {
				continue
			}
			if isClientOrEngine {
				if target == "internal/collectors" || strings.HasPrefix(target, "internal/collectors/") {
					t.Errorf("%s: client/engine package %s must not import collector package %q", f.rel, f.pkg, target)
				}
				if clientAndEngineForbidden[target] {
					t.Errorf("%s: client/engine package %s must not import %q", f.rel, f.pkg, target)
				}
			}
			if isAdmin {
				if target == "internal/collectors" || strings.HasPrefix(target, "internal/collectors/") {
					t.Errorf("%s: admin surface must not import collector package %q", f.rel, target)
				}
				if adminForbidden[target] {
					t.Errorf("%s: admin surface must not import %q", f.rel, target)
				}
			}
		}
	}
}
