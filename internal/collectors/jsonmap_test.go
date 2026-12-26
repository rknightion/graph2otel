// SPDX-License-Identifier: Apache-2.0

package collectors_test

import (
	"reflect"
	"testing"

	"github.com/rknightion/graph2otel/internal/collectors"
)

func TestJSONMapHelpers(t *testing.T) {
	nested := map[string]any{"k": "v"}

	tests := []struct {
		name       string
		m          map[string]any
		key        string
		wantStr    string
		wantBool   bool
		wantNested map[string]any
	}{
		{
			name:    "nil map",
			m:       nil,
			key:     "k",
			wantStr: "",
		},
		{
			name:    "missing key",
			m:       map[string]any{"other": "val"},
			key:     "k",
			wantStr: "",
		},
		{
			name:     "wrong type",
			m:        map[string]any{"k": 42},
			key:      "k",
			wantStr:  "",
			wantBool: false,
		},
		{
			name:    "string value",
			m:       map[string]any{"k": "hello"},
			key:     "k",
			wantStr: "hello",
		},
		{
			name:     "bool value",
			m:        map[string]any{"k": true},
			key:      "k",
			wantBool: true,
		},
		{
			name:       "nested map value",
			m:          map[string]any{"k": nested},
			key:        "k",
			wantNested: nested,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := collectors.Str(tc.m, tc.key); got != tc.wantStr {
				t.Errorf("Str(%v, %q) = %q, want %q", tc.m, tc.key, got, tc.wantStr)
			}
			if got := collectors.Bool(tc.m, tc.key); got != tc.wantBool {
				t.Errorf("Bool(%v, %q) = %v, want %v", tc.m, tc.key, got, tc.wantBool)
			}
			if got := collectors.Nested(tc.m, tc.key); !reflect.DeepEqual(got, tc.wantNested) {
				t.Errorf("Nested(%v, %q) = %v, want %v", tc.m, tc.key, got, tc.wantNested)
			}
		})
	}
}
