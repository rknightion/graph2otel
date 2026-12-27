package activity

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/rknightion/graph2otel/internal/collectors/m365/internal/auditmap"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

func TestMapClassicAttrsExtendedPropertiesAlignment(t *testing.T) {
	tests := []struct {
		name        string
		extProps    any
		wantPresent bool
		wantNames   []string
		wantValues  []string
	}{
		{
			name: "empty value preserves alignment with subsequent entries",
			extProps: []any{
				map[string]any{"Name": "first", "Value": ""},
				map[string]any{"Name": "second", "Value": "value"},
			},
			wantPresent: true,
			wantNames:   []string{"first", "second"},
			wantValues:  []string{"", "value"},
		},
		{
			name: "missing or nil value preserves alignment",
			extProps: []any{
				map[string]any{"Name": "first"},
				map[string]any{"Name": "second", "Value": nil},
				map[string]any{"Name": "third", "Value": "value"},
			},
			wantPresent: true,
			wantNames:   []string{"first", "second", "third"},
			wantValues:  []string{"", "", "value"},
		},
		{
			name: "single entry with empty value emits both aligned slices",
			extProps: []any{
				map[string]any{"Name": "first", "Value": ""},
			},
			wantPresent: true,
			wantNames:   []string{"first"},
			wantValues:  []string{""},
		},
		{
			name: "empty or missing name with non-empty value preserves alignment",
			extProps: []any{
				map[string]any{"Name": "", "Value": "orphan"},
				map[string]any{"Value": "also-orphan"},
				map[string]any{"Name": "second", "Value": "value"},
			},
			wantPresent: true,
			wantNames:   []string{"", "", "second"},
			wantValues:  []string{"orphan", "also-orphan", "value"},
		},
		{
			name: "entries where both name and value are empty or malformed are skipped",
			extProps: []any{
				map[string]any{"Name": "", "Value": ""},
				map[string]any{},
				"not-an-object",
				nil,
				map[string]any{"Name": "second", "Value": "value"},
			},
			wantPresent: true,
			wantNames:   []string{"second"},
			wantValues:  []string{"value"},
		},
		{
			name: "whitespace-only name and value are preserved verbatim",
			extProps: []any{
				map[string]any{"Name": " ", "Value": "  "},
				map[string]any{"Name": "second", "Value": "value"},
			},
			wantPresent: true,
			wantNames:   []string{" ", "second"},
			wantValues:  []string{"  ", "value"},
		},
		{
			name: "embedded commas quotes and backslashes survive JSON array encoding",
			extProps: []any{
				map[string]any{"Name": "additionalDetails", "Value": `{"User-Agent":"Mozilla/5.0","AppId":"app-guid"}`},
				map[string]any{"Name": "Name,With,Commas", "Value": `C:\path\with,comma`},
			},
			wantPresent: true,
			wantNames:   []string{"additionalDetails", "Name,With,Commas"},
			wantValues:  []string{`{"User-Agent":"Mozilla/5.0","AppId":"app-guid"}`, `C:\path\with,comma`},
		},
		{
			name: "all empty or malformed entries omit both attributes",
			extProps: []any{
				map[string]any{"Name": "", "Value": ""},
				map[string]any{},
				"not-an-object",
				nil,
			},
			wantPresent: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			attrs := telemetry.Attrs{}
			auditmap.MapClassicAttrs(attrs, map[string]any{
				"ExtendedProperties": tc.extProps,
			})

			rawNames, hasNames := attrs[semconv.AttrExtendedPropertyNames]
			rawValues, hasValues := attrs[semconv.AttrExtendedPropertyValues]

			if !tc.wantPresent {
				if hasNames || hasValues {
					t.Fatalf("expected extended property attributes omitted, got names=%v (%v) values=%v (%v)",
						rawNames, hasNames, rawValues, hasValues)
				}
				return
			}

			if !hasNames || !hasValues {
				t.Fatalf("expected both extended property attributes present, got hasNames=%v (%v) hasValues=%v (%v)",
					hasNames, rawNames, hasValues, rawValues)
			}

			rawNamesStr, ok := rawNames.(string)
			if !ok {
				t.Fatalf("extended_property_names type = %T, want string (JSON array)", rawNames)
			}
			rawValuesStr, ok := rawValues.(string)
			if !ok {
				t.Fatalf("extended_property_values type = %T, want string (JSON array)", rawValues)
			}
			var names, values []string
			if err := json.Unmarshal([]byte(rawNamesStr), &names); err != nil {
				t.Fatalf("extended_property_names = %q is not a valid JSON string array: %v", rawNamesStr, err)
			}
			if err := json.Unmarshal([]byte(rawValuesStr), &values); err != nil {
				t.Fatalf("extended_property_values = %q is not a valid JSON string array: %v", rawValuesStr, err)
			}
			if len(names) != len(values) {
				t.Fatalf("extended_property_names (%d: %q) and extended_property_values (%d: %q) must have equal length",
					len(names), names, len(values), values)
			}
			if !slices.Equal(names, tc.wantNames) {
				t.Errorf("extended_property_names = %q, want %q", names, tc.wantNames)
			}
			if !slices.Equal(values, tc.wantValues) {
				t.Errorf("extended_property_values = %q, want %q", values, tc.wantValues)
			}
		})
	}
}
