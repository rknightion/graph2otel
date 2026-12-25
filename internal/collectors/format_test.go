// SPDX-License-Identifier: Apache-2.0

package collectors_test

import (
	"slices"
	"testing"

	"github.com/rknightion/graph2otel/internal/collectors"
)

func TestOrUnknown(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: "unknown"},
		{name: "non-empty", in: "active", want: "active"},
		{name: "already unknown", in: "unknown", want: "unknown"},
		{name: "whitespace preserved", in: " ", want: " "},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := collectors.OrUnknown(tc.in); got != tc.want {
				t.Errorf("OrUnknown(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestBoolFloat64(t *testing.T) {
	if got := collectors.BoolFloat64(true); got != 1 {
		t.Errorf("BoolFloat64(true) = %v, want 1", got)
	}
	if got := collectors.BoolFloat64(false); got != 0 {
		t.Errorf("BoolFloat64(false) = %v, want 0", got)
	}
}

func TestTruncateSlice(t *testing.T) {
	tests := []struct {
		name      string
		in        []string
		max       int
		want      []string
		wantTrunc bool
	}{
		{name: "nil slice", in: nil, max: 3, want: nil, wantTrunc: false},
		{name: "empty slice", in: []string{}, max: 3, want: []string{}, wantTrunc: false},
		{name: "under bound", in: []string{"a", "b"}, max: 3, want: []string{"a", "b"}, wantTrunc: false},
		{name: "exact bound", in: []string{"a", "b", "c"}, max: 3, want: []string{"a", "b", "c"}, wantTrunc: false},
		{name: "over bound", in: []string{"a", "b", "c", "d"}, max: 2, want: []string{"a", "b"}, wantTrunc: true},
		{name: "zero max non-empty", in: []string{"a", "b"}, max: 0, want: nil, wantTrunc: true},
		{name: "negative max non-empty", in: []string{"a", "b"}, max: -1, want: nil, wantTrunc: true},
		{name: "zero max nil", in: nil, max: 0, want: nil, wantTrunc: false},
		{name: "negative max empty", in: []string{}, max: -3, want: nil, wantTrunc: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := slices.Clone(tc.in)
			got, trunc := collectors.TruncateSlice(tc.in, tc.max)
			if trunc != tc.wantTrunc {
				t.Fatalf("TruncateSlice() truncated = %v, want %v", trunc, tc.wantTrunc)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("TruncateSlice() = %v, want %v", got, tc.want)
			}
			if tc.wantTrunc && tc.max > 0 {
				if cap(got) != tc.max {
					t.Fatalf("cap(got) = %d, want %d", cap(got), tc.max)
				}
				_ = append(got, "mutated")
				if !slices.Equal(tc.in, orig) {
					t.Fatalf("append mutated source slice: got %v, want %v", tc.in, orig)
				}
			}
		})
	}

	t.Run("non-string slice type", func(t *testing.T) {
		in := []int{10, 20, 30}
		got, trunc := collectors.TruncateSlice(in, 2)
		if !trunc || !slices.Equal(got, []int{10, 20}) || cap(got) != 2 {
			t.Fatalf("TruncateSlice(%v, 2) = (%v, %v, cap=%d), want ([10 20], true, cap=2)", in, got, trunc, cap(got))
		}
	})
}
