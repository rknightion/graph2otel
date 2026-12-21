package exportjob

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// testBlobURL is a storage URL as the export service returns it, with a
// placeholder query.
const testBlobURL = "https://account.blob.core.windows.net/container/export.zip?sv=2024-01-01&sig=placeholder-signature"

// localDownloader is the production downloader with its connections served by a
// local TLS test server, whatever host the URL names.
func localDownloader(t *testing.T, srv *httptest.Server) *httpDownloader {
	t.Helper()
	d, ok := DefaultDownloader().(*httpDownloader)
	if !ok {
		t.Fatal("DefaultDownloader did not return *httpDownloader")
	}
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com" // a name the test certificate covers
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	d.client.Transport = tr
	return d
}
