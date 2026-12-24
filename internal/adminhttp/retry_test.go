package adminhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/rknightion/graph2otel/internal/graphclient"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func fastBackoff() *graphclient.Backoff {
	return &graphclient.Backoff{Base: time.Millisecond, Max: time.Millisecond}
}

func TestNoRetryWhenConfigRetryUnset(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		var attempts int
		cfg := testConfig(telemetrytest.New(), nil)
		cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("fail")),
				Request:    req,
			}, nil
		})

		resp := doGet(t, NewClient(cfg), "https://example.test/resource", "lbl")
		if resp.StatusCode != status {
			t.Errorf("status %d: got %d", status, resp.StatusCode)
		}
		if attempts != 1 {
			t.Errorf("status %d: attempts = %d, want 1 when Retry is nil", status, attempts)
		}
	}
}

func TestRetryOn429And5xx(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
	}{
		{"429 then 200", []int{http.StatusTooManyRequests, http.StatusOK}},
		{"500 then 503 then 200", []int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusOK}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts int
			bodies := make([]*closeTrackingBody, 0, len(tc.statuses))
			cfg := testConfig(telemetrytest.New(), nil)
			cfg.Retry = &RetryConfig{MaxRetries: 3, Backoff: fastBackoff()}
			cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				status := tc.statuses[attempts]
				attempts++
				body := &closeTrackingBody{Reader: strings.NewReader("payload")}
				bodies = append(bodies, body)
				return &http.Response{
					StatusCode: status,
					Header:     make(http.Header),
					Body:       body,
					Request:    req,
				}, nil
			})

			resp := doGet(t, NewClient(cfg), "https://example.test/resource", "lbl")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if attempts != len(tc.statuses) {
				t.Errorf("attempts = %d, want %d", attempts, len(tc.statuses))
			}
			for i := 0; i < len(bodies)-1; i++ {
				if !bodies[i].readEOF || !bodies[i].closed {
					t.Errorf("discarded body %d: readEOF=%v closed=%v, want both true", i, bodies[i].readEOF, bodies[i].closed)
				}
			}
		})
	}
}

func TestRetryExhaustsDefaultMaxRetries(t *testing.T) {
	var attempts int
	cfg := testConfig(telemetrytest.New(), nil)
	cfg.Retry = &RetryConfig{MaxRetries: 0, Backoff: fastBackoff()}
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("unavailable")),
			Request:    req,
		}, nil
	})

	resp := doGet(t, NewClient(cfg), "https://example.test/resource", "lbl")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	// Initial attempt + DefaultMaxRetries retries.
	if want := 1 + DefaultMaxRetries; attempts != want {
		t.Errorf("attempts = %d, want %d", attempts, want)
	}
}

func TestNoRetryOnNon429ClientErrors(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		var attempts int
		cfg := testConfig(telemetrytest.New(), nil)
		cfg.Retry = &RetryConfig{MaxRetries: 3, Backoff: fastBackoff()}
		cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("client error")),
				Request:    req,
			}, nil
		})

		resp := doGet(t, NewClient(cfg), "https://example.test/resource", "lbl")
		if resp.StatusCode != status {
			t.Errorf("status %d: got %d", status, resp.StatusCode)
		}
		if attempts != 1 {
			t.Errorf("status %d: attempts = %d, want 1", status, attempts)
		}
	}
}

func TestRetryHonorsRetryAfterHeader(t *testing.T) {
	var attempts int
	cfg := testConfig(telemetrytest.New(), nil)
	cfg.Retry = &RetryConfig{MaxRetries: 1, Backoff: fastBackoff()}
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{headerRetryAfter: []string{"0.03"}},
				Body:       io.NopCloser(strings.NewReader("throttled")),
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	})

	start := time.Now()
	resp := doGet(t, NewClient(cfg), "https://example.test/resource", "lbl")
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK || attempts != 2 {
		t.Fatalf("status=%d attempts=%d, want 200 and 2", resp.StatusCode, attempts)
	}
	if elapsed < 25*time.Millisecond {
		t.Errorf("elapsed = %v, want >= 25ms from Retry-After: 0.03", elapsed)
	}
}

func TestRetryRewindsRequestBodyViaGetBody(t *testing.T) {
	const wantPayload = `{"limit":100,"skip":0}`
	var seenBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		seenBodies = append(seenBodies, string(raw))
		if len(seenBodies) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := testConfig(telemetrytest.New(), nil)
	cfg.Retry = &RetryConfig{MaxRetries: 3, Backoff: fastBackoff()}
	client := NewClient(cfg)

	req, err := http.NewRequestWithContext(
		WithLabel(context.Background(), "post"),
		http.MethodPost,
		srv.URL+"/query",
		bytes.NewReader([]byte(wantPayload)),
	)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(seenBodies) != 3 {
		t.Fatalf("attempts = %d, want 3", len(seenBodies))
	}
	for i, got := range seenBodies {
		if got != wantPayload {
			t.Errorf("attempt %d body = %q, want %q", i+1, got, wantPayload)
		}
	}
}

func TestRetryPropagatesGetBodyError(t *testing.T) {
	wantErr := errors.New("rewind failed")
	var attempts int
	cfg := testConfig(telemetrytest.New(), nil)
	cfg.Retry = &RetryConfig{MaxRetries: 2, Backoff: fastBackoff()}
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("unavailable")),
			Request:    req,
		}, nil
	})

	req, err := http.NewRequestWithContext(WithLabel(context.Background(), "post"), http.MethodPost, "https://example.test/query", strings.NewReader("body"))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.GetBody = func() (io.ReadCloser, error) { return nil, wantErr }

	_, err = NewClient(cfg).Do(req)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Do error = %v, want %v", err, wantErr)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1", attempts)
	}
}

func TestRetryTransportStopsAfterCanceledBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstRequest := make(chan struct{})
	var attempts int
	body := &closeTrackingBody{Reader: strings.NewReader("retryable")}
	cfg := testConfig(telemetrytest.New(), nil)
	cfg.Retry = &RetryConfig{MaxRetries: 1, Backoff: graphclient.NewBackoff()}
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			close(firstRequest)
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{headerRetryAfter: []string{"60"}},
				Body:       body,
				Request:    req,
			}, nil
		}
		return nil, req.Context().Err()
	})
	req, err := http.NewRequestWithContext(WithLabel(ctx, "lbl"), http.MethodGet, "https://example.test/resource", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	result := make(chan error, 1)
	go func() {
		_, err := NewClient(cfg).Do(req)
		result <- err
	}()
	<-firstRequest
	cancel()

	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("Do error = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Errorf("underlying requests = %d, want 1", attempts)
	}
	if !body.readEOF {
		t.Error("discarded retryable response body was not read to EOF")
	}
	if !body.closed {
		t.Error("discarded retryable response body was not closed")
	}
}

func TestRetryRecordsOneMeasurementPerAttemptAndGatesRetries(t *testing.T) {
	statuses := []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusOK}
	var attempts int
	rec := telemetrytest.New()
	cfg := testConfig(rec, rate.NewLimiter(rate.Every(20*time.Millisecond), 1))
	cfg.Retry = &RetryConfig{MaxRetries: 3, Backoff: fastBackoff()}
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		status := statuses[attempts]
		attempts++
		return &http.Response{
			StatusCode: status,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("resp")),
			Request:    req,
		}, nil
	})

	start := time.Now()
	resp := doGet(t, NewClient(cfg), "https://example.test/resource", "op")
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	// 3 physical attempts with burst 1 at 1 token / 20ms => >= 40ms.
	if elapsed < 35*time.Millisecond {
		t.Errorf("3 attempts took %v, want >= 35ms (retried attempts must also wait on the limiter)", elapsed)
	}

	durations := rec.MetricPoints("t.duration")
	gotCounts := make(map[string]uint64, len(durations))
	for _, p := range durations {
		gotCounts[p.Attrs[AttrHTTPStatusCode]] += p.Count
	}
	wantCounts := map[string]uint64{"429": 1, "503": 1, "200": 1}
	if len(gotCounts) != len(wantCounts) {
		t.Fatalf("duration status counts = %v, want %v", gotCounts, wantCounts)
	}
	for status, want := range wantCounts {
		if got := gotCounts[status]; got != want {
			t.Errorf("duration count for status %s = %d, want %d", status, got, want)
		}
	}
	if pts := rec.MetricPoints("t.4xx"); len(pts) != 1 || pts[0].Value != 1 {
		t.Errorf("4xx points = %+v, want 1 point with value 1", pts)
	}
	if pts := rec.MetricPoints("t.throttle"); len(pts) != 1 || pts[0].Value != 1 {
		t.Errorf("throttle points = %+v, want 1 point with value 1", pts)
	}
	if pts := rec.MetricPoints("t.5xx"); len(pts) != 1 || pts[0].Value != 1 {
		t.Errorf("5xx points = %+v, want 1 point with value 1", pts)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type closeTrackingBody struct {
	io.Reader
	closed  bool
	readEOF bool
}

func (b *closeTrackingBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := b.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		b.readEOF = true
	}
	return n, err
}

func (b *closeTrackingBody) Close() error {
	b.closed = true
	return nil
}
