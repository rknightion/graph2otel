// SPDX-License-Identifier: Apache-2.0

package graphclient

import (
	"errors"
	"strconv"
	"strings"
)

// HasStatus reports whether err represents an HTTP response with any of codes.
// It returns false for nil. When err unwraps to *HTTPStatusError, only its
// StatusCode is checked; otherwise it falls back to matching "status <code>"
// in err.Error() for plain-string test fakes and synthetic batch errors.
func HasStatus(err error, codes ...int) bool {
	if err == nil || len(codes) == 0 {
		return false
	}
	var httpErr *HTTPStatusError
	if errors.As(err, &httpErr) {
		if httpErr == nil {
			return false
		}
		for _, code := range codes {
			if httpErr.StatusCode == code {
				return true
			}
		}
		return false
	}
	msg := err.Error()
	for _, code := range codes {
		if strings.Contains(msg, "status "+strconv.Itoa(code)) {
			return true
		}
	}
	return false
}
