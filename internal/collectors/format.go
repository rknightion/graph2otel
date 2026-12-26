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

// BoolFloat64 maps b to 1 when true and 0 when false, for 0/1 state gauges.
func BoolFloat64(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// TruncateSlice returns vals and false when len(vals) <= max. Otherwise it
// returns a prefix of at most max elements with no spare backing-array
// capacity (vals[:max:max]) and true so appending cannot overwrite omitted
// elements. When max <= 0, it returns nil and len(vals) > 0.
func TruncateSlice[T any](vals []T, max int) ([]T, bool) {
	if max <= 0 {
		return nil, len(vals) > 0
	}
	if len(vals) > max {
		return vals[:max:max], true
	}
	return vals, false
}
