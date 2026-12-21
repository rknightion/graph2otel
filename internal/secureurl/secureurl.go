// Package secureurl decides which endpoints may be sent a credential.
package secureurl

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Allowed reports whether a credential may be sent to u: over HTTPS, or over
// HTTP to a loopback address, where the request does not leave the host.
func Allowed(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return u.Scheme == "http" && (strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()))
}

// RefuseRedirect is an http.Client CheckRedirect that returns the redirect
// response to the caller instead of following it.
func RefuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
