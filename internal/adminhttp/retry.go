package adminhttp

import (
	"io"
	"net/http"
	"time"

	"github.com/rknightion/graph2otel/internal/graphclient"
)

// DefaultMaxRetries is the retry budget used when RetryConfig.MaxRetries <= 0.
const DefaultMaxRetries = 3

const headerRetryAfter = "Retry-After"

// RetryConfig enables retries for transient HTTP responses (429 and 5xx).
// Leaving Config.Retry nil disables retries entirely.
type RetryConfig struct {
	// MaxRetries caps retries after the initial attempt; <= 0 means
	// DefaultMaxRetries.
	MaxRetries int
	// Backoff computes the sleep between attempts; nil means
	// graphclient.NewBackoff().
	Backoff *graphclient.Backoff
}

// retryTransport retries 429 and 5xx responses with backoff, draining and
// closing discarded response bodies, honoring context cancellation during
// backoff, and rewinding request bodies via req.GetBody.
type retryTransport struct {
	next       http.RoundTripper
	backoff    *graphclient.Backoff
	maxRetries int
}

func newRetryTransport(next http.RoundTripper, cfg *RetryConfig) *retryTransport {
	backoff := cfg.Backoff
	if backoff == nil {
		backoff = graphclient.NewBackoff()
	}
	return &retryTransport{
		next:       next,
		backoff:    backoff,
		maxRetries: cfg.MaxRetries,
	}
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	maxRetries := t.maxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	backoff := t.backoff
	if backoff == nil {
		backoff = graphclient.NewBackoff()
	}

	var resp *http.Response
	var err error
	for attempt := 0; ; attempt++ {
		resp, err = t.next.RoundTrip(req)
		if err != nil || resp == nil || !isRetryable(resp.StatusCode) || attempt >= maxRetries {
			return resp, err
		}

		delay := backoff.Delay(attempt, graphclient.ParseRetryAfter(resp.Header.Get(headerRetryAfter)))
		// Drain and close the discarded response body so the connection can be reused.
		if resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}

		if !sleepCtx(req, delay) {
			return nil, req.Context().Err()
		}
		if err := rewindBody(req); err != nil {
			return nil, err
		}
	}
}

// isRetryable reports whether a status is worth another attempt. Only 429 and
// 5xx are retried; other 4xx statuses are permanent client errors.
func isRetryable(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || (statusCode >= 500 && statusCode < 600)
}

// sleepCtx waits for d, returning false if the request's context ended first.
func sleepCtx(req *http.Request, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-req.Context().Done():
		return false
	case <-timer.C:
		return true
	}
}

// rewindBody restores a request body for the next attempt using req.GetBody.
func rewindBody(req *http.Request) error {
	if req.Body == nil || req.GetBody == nil {
		return nil
	}
	body, err := req.GetBody()
	if err != nil {
		return err //nolint:wrapcheck // GetBody's error is already specific
	}
	req.Body = body
	return nil
}
