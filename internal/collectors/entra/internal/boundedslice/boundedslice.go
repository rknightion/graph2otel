// Package boundedslice provides slice truncation for Entra collectors.
package boundedslice

// Truncate returns the original slice and false if its length is at most max.
// Otherwise it returns a prefix that shares the backing array but has no spare
// capacity, and true. Appending to that prefix cannot overwrite omitted elements.
func Truncate[T any](vals []T, max int) ([]T, bool) {
	if len(vals) > max {
		return vals[:max:max], true
	}
	return vals, false
}
