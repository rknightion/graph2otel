package exportjob

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// The download URL comes from a service response, so only HTTPS blob storage is
// fetched.
func TestDownloadRefusesURLsOutsideBlobStorage(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	dl := localDownloader(t, srv)

	for _, url := range []string{
		"http://account.blob.core.windows.net/export.zip",
		"https://example.com/export.zip",
		"https://127.0.0.1/export.zip",
		"https://blob.core.windows.net/export.zip",
		"https://account.blob.core.windows.net.example.com/export.zip",
		"https://user" + "@" + "account.blob.core.windows.net/export.zip",
		"https://account.blob.core.windows.net:8443/export.zip",
	} {
		if _, err := dl.Download(context.Background(), url); err == nil {
			t.Errorf("Download(%q): want an error", url)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("server received %d requests, want 0", n)
	}
}

func TestDownloadDoesNotFollowRedirects(t *testing.T) {
	var followed atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Add(1)
			return
		}
		http.Redirect(w, r, "https://other.blob.core.windows.net/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	if _, err := localDownloader(t, srv).Download(context.Background(), testBlobURL); err == nil {
		t.Error("Download of a redirecting URL: want an error")
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("redirect was followed %d times, want 0", n)
	}
}
