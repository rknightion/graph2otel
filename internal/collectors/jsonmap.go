// SPDX-License-Identifier: Apache-2.0

package collectors

// Str returns the string value at m[key], or "" if m is nil, key is absent,
// or the value is not a string.
func Str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// Bool returns the bool value at m[key], or false if m is nil, key is absent,
// or the value is not a bool.
func Bool(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

// Nested returns the nested map at m[key], or nil if m is nil, key is absent,
// or the value is not a map[string]any.
func Nested(m map[string]any, key string) map[string]any {
	n, _ := m[key].(map[string]any)
	return n
}
