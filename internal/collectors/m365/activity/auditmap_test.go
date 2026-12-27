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

func TestMapClassicAttrsDLPParallelGroupsAlignment(t *testing.T) {
	decodeGroup := func(t *testing.T, attrs telemetry.Attrs, keys []string, wantPresent bool) [][]string {
		t.Helper()
		present := make([]bool, len(keys))
		anyPresent := false
		allPresent := true
		for i, k := range keys {
			_, ok := attrs[k]
			present[i] = ok
			anyPresent = anyPresent || ok
			allPresent = allPresent && ok
		}
		if !wantPresent {
			if anyPresent {
				t.Fatalf("expected group %v omitted, got presence=%v", keys, present)
			}
			return nil
		}
		if !allPresent {
			t.Fatalf("expected all keys in group %v present, got presence=%v", keys, present)
		}
		out := make([][]string, len(keys))
		for i, k := range keys {
			raw, ok := attrs[k].(string)
			if !ok {
				t.Fatalf("%s type = %T, want string (JSON array)", k, attrs[k])
			}
			var vals []string
			if err := json.Unmarshal([]byte(raw), &vals); err != nil {
				t.Fatalf("%s = %q is not a valid JSON string array: %v", k, raw, err)
			}
			out[i] = vals
		}
		for i := 1; i < len(out); i++ {
			if len(out[i]) != len(out[0]) {
				t.Fatalf("group %v length mismatch: %s=%d (%q) vs %s=%d (%q)",
					keys, keys[0], len(out[0]), out[0], keys[i], len(out[i]), out[i])
			}
		}
		return out
	}

	policyKeys := []string{semconv.AttrDlpPolicyNames, semconv.AttrDlpPolicyIds}
	sitKeys := []string{
		semconv.AttrDlpSensitiveTypeNames,
		semconv.AttrDlpSensitiveTypeIds,
		semconv.AttrDlpMatchConfidences,
		semconv.AttrDlpMatchCounts,
	}

	t.Run("policy group preserves commas quotes missing fields and pair dedupe", func(t *testing.T) {
		attrs := telemetry.Attrs{}
		auditmap.MapClassicAttrs(attrs, map[string]any{
			"PolicyDetails": []any{
				map[string]any{"PolicyName": `Finance, Legal & "PII"`, "PolicyId": "pol-1"},
				// Exact duplicate pair should dedupe once.
				map[string]any{"PolicyName": `Finance, Legal & "PII"`, "PolicyId": "pol-1"},
				// Same name with a distinct ID must keep both aligned.
				map[string]any{"PolicyName": `Finance, Legal & "PII"`, "PolicyId": "pol-2"},
				// Missing PolicyId must keep empty slot rather than shifting subsequent IDs.
				map[string]any{"PolicyName": `Path\With,Comma`},
				// Missing PolicyName with non-empty PolicyId keeps empty name slot.
				map[string]any{"PolicyName": "", "PolicyId": "pol-4"},
				// All-empty or malformed entries are skipped.
				map[string]any{"PolicyName": "", "PolicyId": ""},
				map[string]any{},
				"not-an-object",
				nil,
			},
		})

		got := decodeGroup(t, attrs, policyKeys, true)
		wantNames := []string{`Finance, Legal & "PII"`, `Finance, Legal & "PII"`, `Path\With,Comma`, ""}
		wantIDs := []string{"pol-1", "pol-2", "", "pol-4"}
		if !slices.Equal(got[0], wantNames) {
			t.Errorf("dlp_policy_names = %q, want %q", got[0], wantNames)
		}
		if !slices.Equal(got[1], wantIDs) {
			t.Errorf("dlp_policy_ids = %q, want %q", got[1], wantIDs)
		}
	})

	t.Run("sensitive type group preserves commas quotes empty slots and skips all-empty entries", func(t *testing.T) {
		attrs := telemetry.Attrs{}
		auditmap.MapClassicAttrs(attrs, map[string]any{
			"PolicyDetails": []any{
				map[string]any{
					"PolicyName": "Policy A",
					"PolicyId":   "pol-a",
					"Rules": []any{
						map[string]any{
							"RuleName": "Rule 1",
							"ConditionsMatched": map[string]any{
								"SensitiveInformation": []any{
									map[string]any{
										"SensitiveInformationTypeName": `U.K. National Insurance, Tax & "NINO"`,
										"SensitiveType":                "sit-1",
										"Confidence":                   85,
										"Count":                        3,
									},
									// Missing name preserves empty slot at index 1.
									map[string]any{
										"SensitiveType": "sit-2",
										"Confidence":    75,
										"Count":         1,
									},
									// Missing confidence preserves empty slot at index 2.
									map[string]any{
										"SensitiveInformationTypeName": `Custom\Secret,Key`,
										"SensitiveType":                "sit-3",
										"Count":                        2,
									},
									// All four SIT fields empty: skipped from parallel arrays,
									// while Location/ResultsTruncated still map.
									map[string]any{
										"Location": "Message Body",
										"SensitiveInformationDetections": map[string]any{
											"ResultsTruncated": true,
										},
									},
									"not-an-object",
								},
							},
						},
					},
				},
			},
		})

		got := decodeGroup(t, attrs, sitKeys, true)
		wantNames := []string{`U.K. National Insurance, Tax & "NINO"`, "", `Custom\Secret,Key`}
		wantIDs := []string{"sit-1", "sit-2", "sit-3"}
		wantConfs := []string{"85", "75", ""}
		wantCounts := []string{"3", "1", "2"}
		if !slices.Equal(got[0], wantNames) {
			t.Errorf("dlp_sensitive_type_names = %q, want %q", got[0], wantNames)
		}
		if !slices.Equal(got[1], wantIDs) {
			t.Errorf("dlp_sensitive_type_ids = %q, want %q", got[1], wantIDs)
		}
		if !slices.Equal(got[2], wantConfs) {
			t.Errorf("dlp_match_confidences = %q, want %q", got[2], wantConfs)
		}
		if !slices.Equal(got[3], wantCounts) {
			t.Errorf("dlp_match_counts = %q, want %q", got[3], wantCounts)
		}
		if attrs[semconv.AttrDlpMatchLocation] != "Message Body" {
			t.Errorf("dlp_match_location = %v, want Message Body", attrs[semconv.AttrDlpMatchLocation])
		}
		if attrs[semconv.AttrDlpResultsTruncated] != "true" {
			t.Errorf("dlp_results_truncated = %v, want true", attrs[semconv.AttrDlpResultsTruncated])
		}
	})

	t.Run("all-empty policy and sensitive type entries omit both groups", func(t *testing.T) {
		attrs := telemetry.Attrs{}
		auditmap.MapClassicAttrs(attrs, map[string]any{
			"PolicyDetails": []any{
				map[string]any{
					"PolicyName": "",
					"PolicyId":   "",
					"Rules": []any{
						map[string]any{
							"ConditionsMatched": map[string]any{
								"SensitiveInformation": []any{
									map[string]any{},
									nil,
								},
							},
						},
					},
				},
			},
		})
		decodeGroup(t, attrs, policyKeys, false)
		decodeGroup(t, attrs, sitKeys, false)
	})
}
