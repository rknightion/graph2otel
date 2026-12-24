// SPDX-License-Identifier: Apache-2.0

package blobpipeline

// TenantPrefix returns the tenant-level Azure Monitor diagnostic-settings
// listing prefix ("tenantId=<tenantID>/") used instead of the subscription-scoped
// "resourceId=..." layout documented by Microsoft.
func TenantPrefix(tenantID string) string {
	return "tenantId=" + tenantID + "/"
}
