package exportjob

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Download errors reach logs, traces and the status page, so they carry neither
// the URL's query nor the response body.
func TestDownloadErrorsOmitURLQueryAndResponseBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("placeholder-response-body"))
	}))
	defer srv.Close()
	dl := localDownloader(t, srv)

	check := func(name, url, want string) {
		t.Helper()
		_, err := dl.Download(context.Background(), url)
		if err == nil {
			t.Fatalf("%s: want an error", name)
		}
		if msg := err.Error(); strings.Contains(msg, "placeholder-") || !strings.Contains(msg, want) {
			t.Errorf("%s: error = %q, want %q and no query or body", name, msg, want)
		}
	}
	check("status", testBlobURL, "status 403")
	check("malformed URL", testBlobURL+"\x7f", "build download request")
	srv.Close()
	dl.client.CloseIdleConnections()
	check("transport", testBlobURL, "refused")
}
