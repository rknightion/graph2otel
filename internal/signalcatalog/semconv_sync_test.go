package signalcatalog

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// upstreamSemconvAttrs are standard OpenTelemetry semantic-convention attribute
// keys referenced from the pinned upstream dependency in telemetry/registry/manifest.yaml
// rather than re-declared in internal/telemetry/semconv/attributes.go.
var upstreamSemconvAttrs = map[string]bool{
	"error.type":                true,
	"http.request.method":       true,
	"http.response.status_code": true,
	"server.address":            true,
}

// TestWeaverRegistryMatchesEmittedSelfObsMetrics keeps telemetry/registry/metrics.yaml
// (and its Weaver-generated internal/telemetry/semconv/metrics.go) in 1:1 sync with
// every graph2otel.* and shared exporter metric emitted by the codebase.
func TestWeaverRegistryMatchesEmittedSelfObsMetrics(t *testing.T) {
	cat, err := Load(repoRoot)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	weaverMetrics := loadWeaverMetrics(t, filepath.Join(repoRoot, "internal", "telemetry", "semconv", "metrics.go"))
	if len(weaverMetrics) == 0 {
		t.Fatal("no metrics parsed from internal/telemetry/semconv/metrics.go")
	}

	weaverAttrs := loadWeaverAttrKeys(t, filepath.Join(repoRoot, "internal", "telemetry", "semconv", "attributes.go"))
	if len(weaverAttrs) == 0 {
		t.Fatal("no attributes parsed from internal/telemetry/semconv/attributes.go")
	}

	emitted := make(map[string]string)
	for _, m := range cat.Metrics {
		if m.Domain != "graph2otel" {
			continue
		}
		emitted[m.Name] = m.Unit
		gotUnit, ok := weaverMetrics[m.Name]
		if !ok {
			t.Errorf("emitted metric %q is missing from telemetry/registry/metrics.yaml (run `just semconv` after adding)", m.Name)
			continue
		}
		if gotUnit != m.Unit {
			t.Errorf("metric %q unit in Weaver registry = %q, emitted = %q", m.Name, gotUnit, m.Unit)
		}
		for _, attr := range m.AttrKeys {
			if upstreamSemconvAttrs[attr] {
				continue
			}
			if !weaverAttrs[attr] {
				t.Errorf("metric %q attribute %q is missing from the telemetry registry", m.Name, attr)
			}
		}
	}

	for name := range weaverMetrics {
		if _, ok := emitted[name]; !ok {
			t.Errorf("Weaver metric %q is not emitted by any graph2otel signal golden", name)
		}
	}
}

func loadWeaverMetrics(t *testing.T, path string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	names := map[string]string{}
	units := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			lit, ok := vs.Values[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", vs.Names[0].Name, err)
			}
			cname := vs.Names[0].Name
			switch {
			case strings.HasSuffix(cname, "Name"):
				names[strings.TrimSuffix(cname, "Name")] = val
			case strings.HasSuffix(cname, "Unit"):
				units[strings.TrimSuffix(cname, "Unit")] = val
			}
		}
	}
	out := make(map[string]string, len(names))
	for prefix, metricName := range names {
		out[metricName] = units[prefix]
	}
	return out
}

func loadWeaverAttrKeys(t *testing.T, path string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]bool{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			call, ok := vs.Values[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				continue
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", vs.Names[0].Name, err)
			}
			out[val] = true
		}
	}
	return out
}
