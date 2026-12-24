// SPDX-License-Identifier: Apache-2.0

package graphclient

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

func TestHasStatus(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		codes []int
		want  bool
	}{
		{
			name:  "nil error",
			err:   nil,
			codes: []int{http.StatusForbidden},
			want:  false,
		},
		{
			name:  "no codes",
			err:   &HTTPStatusError{StatusCode: http.StatusForbidden},
			codes: nil,
			want:  false,
		},
		{
			name:  "typed HTTPStatusError match",
			err:   &HTTPStatusError{Method: http.MethodGet, URL: "https://graph.microsoft.com/v1.0/x", StatusCode: http.StatusForbidden},
			codes: []int{http.StatusForbidden},
			want:  true,
		},
		{
			name:  "typed HTTPStatusError multi-code match",
			err:   &HTTPStatusError{StatusCode: http.StatusNotImplemented},
			codes: []int{http.StatusForbidden, http.StatusNotFound, http.StatusNotImplemented},
			want:  true,
		},
		{
			name:  "wrapped HTTPStatusError match",
			err:   fmt.Errorf("fetch failed: %w", &HTTPStatusError{StatusCode: http.StatusNotFound}),
			codes: []int{http.StatusForbidden, http.StatusNotFound},
			want:  true,
		},
		{
			name:  "typed HTTPStatusError non-matching code",
			err:   &HTTPStatusError{StatusCode: http.StatusInternalServerError},
			codes: []int{http.StatusForbidden, http.StatusNotFound},
			want:  false,
		},
		{
			name: "typed HTTPStatusError ignores status text in body",
			err: &HTTPStatusError{
				Method:     http.MethodGet,
				URL:        "https://graph.microsoft.com/v1.0/x",
				StatusCode: http.StatusInternalServerError,
				Body:       []byte(`upstream reported status 403`),
			},
			codes: []int{http.StatusForbidden},
			want:  false,
		},
		{
			name:  "wrapped HTTPStatusError ignores status text in body",
			err:   fmt.Errorf("poll: %w", &HTTPStatusError{StatusCode: http.StatusInternalServerError, Body: []byte("status 403")}),
			codes: []int{http.StatusForbidden},
			want:  false,
		},
		{
			name:  "plain error string match",
			err:   errors.New("graphclient: GET https://graph.microsoft.com/v1.0/x: status 403: forbidden"),
			codes: []int{http.StatusForbidden},
			want:  true,
		},
		{
			name:  "wrapped plain error string match",
			err:   fmt.Errorf("fetch: %w", errors.New("status 404: not found")),
			codes: []int{http.StatusForbidden, http.StatusNotFound},
			want:  true,
		},
		{
			name:  "plain error string non-matching",
			err:   errors.New("graphclient: GET https://graph.microsoft.com/v1.0/x: status 500: boom"),
			codes: []int{http.StatusForbidden, http.StatusNotFound},
			want:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasStatus(tc.err, tc.codes...); got != tc.want {
				t.Errorf("HasStatus(%v, %v) = %v, want %v", tc.err, tc.codes, got, tc.want)
			}
		})
	}
}
