package exportjob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Download bounds are local to this SAS-url client. Export jobs can run for
// longer than an individual download, so this must not become a scheduler-wide
// context deadline.
const (
	// maxDownloadBytes caps a SAS-url download so a pathological response can't
	// exhaust memory; generous for a fleet-wide export ZIP.
	maxDownloadBytes = 256 << 20
	// defaultDownloadTimeout bounds the Azure Blob request, including headers and
	// body reads, independently of an export job's polling lifetime.
	defaultDownloadTimeout = 5 * time.Minute
	// blobHostSuffix is the Azure public cloud Blob Storage domain, matching the
	// public Graph endpoint that export jobs are created on.
	blobHostSuffix = ".blob.core.windows.net"
)

// httpDownloader is the production Downloader: it fetches the pre-signed
// SAS url with NO Authorization header, because that url is already a
// self-authenticating Azure Blob Storage SAS token — attaching a Graph
// bearer token is neither required nor accepted there.
type httpDownloader struct {
	client *http.Client
}

// DefaultDownloader returns the production Downloader, built on a plain
// *http.Client independent of any package-wide default client. It does not
// follow redirects: a pre-signed blob URL is served directly.
func DefaultDownloader() Downloader {
	return &httpDownloader{client: &http.Client{
		Timeout:       defaultDownloadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Download implements Downloader.
func (d *httpDownloader) Download(ctx context.Context, sasURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sasURL, nil)
	if err != nil {
		return nil, fmt.Errorf("exportjob: build download request: %w", withoutURL(err))
	}
	if err := checkDownloadURL(req.URL); err != nil {
		return nil, err
	}

	resp, err := d.client.Do(req)
	if err != nil {
		err = withoutURL(err)
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("exportjob: download timeout: %w", err)
		}
		return nil, fmt.Errorf("exportjob: download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("exportjob: download: status %d", resp.StatusCode)
	}

	body, err := readDownloadBody(resp.Body, maxDownloadBytes)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("exportjob: download timeout: %w", err)
		}
		return nil, fmt.Errorf("exportjob: read download body: %w", err)
	}
	return body, nil
}

// withoutURL returns the cause of a net/http or net/url error without the URL
// those errors quote: the query of a pre-signed URL is a credential.
func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// checkDownloadURL accepts only HTTPS Blob Storage URLs: the URL comes from a
// service response. The error names the host but never the query.
func checkDownloadURL(u *url.URL) error {
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") ||
		len(host) <= len(blobHostSuffix) || !strings.HasSuffix(host, blobHostSuffix) {
		return fmt.Errorf("exportjob: download: refusing URL with scheme %q and host %q: want https on a *%s host", u.Scheme, u.Host, blobHostSuffix)
	}
	return nil
}

// readDownloadBody reads one byte past limit, so an exact-limit response is
// accepted while an oversized one is reported instead of silently truncated.
func readDownloadBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("download exceeds maximum size of %d bytes", limit)
	}
	return body, nil
}
