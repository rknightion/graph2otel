// SPDX-License-Identifier: Apache-2.0

package blobpipeline_test

import (
	"testing"

	"github.com/rknightion/graph2otel/internal/blobpipeline"
)

func TestTenantPrefix(t *testing.T) {
	tests := []struct {
		name     string
		tenantID string
		want     string
	}{
		{name: "guid", tenantID: "00000000-0000-0000-0000-000000000000", want: "tenantId=00000000-0000-0000-0000-000000000000/"},
		{name: "short id", tenantID: "t1", want: "tenantId=t1/"},
		{name: "empty", tenantID: "", want: "tenantId=/"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := blobpipeline.TenantPrefix(tc.tenantID); got != tc.want {
				t.Errorf("TenantPrefix(%q) = %q, want %q", tc.tenantID, got, tc.want)
			}
		})
	}
}
