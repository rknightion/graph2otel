// SPDX-License-Identifier: Apache-2.0

package collectors

// OrUnknown returns s, or "unknown" when s is empty, keeping bounded metric
// labels and log attributes non-empty.
func OrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
