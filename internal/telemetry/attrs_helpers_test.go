// SPDX-License-Identifier: Apache-2.0

package telemetry_test

import (
	"slices"
	"testing"

	"github.com/rknightion/graph2otel/internal/telemetry"
)

func TestSetCappedStrs(t *testing.T) {
	const key = "items"

	tests := []struct {
		name      string
		vals      []string
		max       int
		wantSet   bool
		want      []string
		wantTrunc bool
	}{
		{name: "nil slice", vals: nil, max: 3, wantSet: false, wantTrunc: false},
		{name: "empty slice", vals: []string{}, max: 3, wantSet: false, wantTrunc: false},
		{name: "nil slice zero max", vals: nil, max: 0, wantSet: false, wantTrunc: false},
		{name: "empty slice negative max", vals: []string{}, max: -1, wantSet: false, wantTrunc: false},
		{name: "non-empty zero max", vals: []string{"a", "b"}, max: 0, wantSet: false, wantTrunc: true},
		{name: "non-empty negative max", vals: []string{"a", "b"}, max: -2, wantSet: false, wantTrunc: true},
		{name: "under bound", vals: []string{"a", "b"}, max: 3, wantSet: true, want: []string{"a", "b"}, wantTrunc: false},
		{name: "exact bound", vals: []string{"a", "b", "c"}, max: 3, wantSet: true, want: []string{"a", "b", "c"}, wantTrunc: false},
		{name: "over bound", vals: []string{"a", "b", "c", "d"}, max: 2, wantSet: true, want: []string{"a", "b"}, wantTrunc: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := slices.Clone(tc.vals)
			attrs := telemetry.Attrs{}
			trunc := telemetry.SetCappedStrs(attrs, key, tc.vals, tc.max)
			if trunc != tc.wantTrunc {
				t.Fatalf("SetCappedStrs() truncated = %v, want %v", trunc, tc.wantTrunc)
			}
			raw, ok := attrs[key]
			if ok != tc.wantSet {
				t.Fatalf("attrs[%q] present = %v, want %v", key, ok, tc.wantSet)
			}
			if !tc.wantSet {
				return
			}
			got, ok := raw.([]string)
			if !ok {
				t.Fatalf("attrs[%q] type = %T, want []string", key, raw)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("attrs[%q] = %v, want %v", key, got, tc.want)
			}
			if tc.wantTrunc {
				if cap(got) != tc.max {
					t.Fatalf("cap(got) = %d, want %d", cap(got), tc.max)
				}
				_ = append(got, "mutated")
				if !slices.Equal(tc.vals, orig) {
					t.Fatalf("append mutated source slice: got %v, want %v", tc.vals, orig)
				}
			}
		})
	}
}
