// SPDX-License-Identifier: Apache-2.0

package collectors_test

import (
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
