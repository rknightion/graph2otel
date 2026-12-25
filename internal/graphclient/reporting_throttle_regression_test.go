package graphclient

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// slidingWindowServer models Microsoft Graph's 5 requests / 10s sliding
// reporting window with no Retry-After header, matching scalegraph's
// permitReport plus optional per-request arrival jitter.
type slidingWindowServer struct {
	limit  int
	window time.Duration
	jitter func(seq int) time.Duration

	mu       sync.Mutex
	seq      int
	recent   []time.Time
	accepted atomic.Int32
	rejected atomic.Int32
}

func (s *slidingWindowServer) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()

	if s.jitter != nil {
		if d := s.jitter(seq); d > 0 {
			time.Sleep(d)
		}
	}

	s.mu.Lock()
	now := time.Now()
	for len(s.recent) > 0 && !s.recent[0].After(now.Add(-s.window)) {
		s.recent = s.recent[1:]
	}
	allowed := len(s.recent) < s.limit
	if allowed {
		s.recent = append(s.recent, now)
	}
	s.mu.Unlock()

	status := http.StatusOK
	if allowed {
		s.accepted.Add(1)
	} else {
		status = http.StatusTooManyRequests
		s.rejected.Add(1)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{"value":[]}`)),
		Request:    req,
	}, nil
}

// TestReportingLimiterRespectsSlidingWindowUnderConcurrentCallers is the #1152
// regression for WorkloadReporting burst and zero-margin pacing. Five
// concurrent reporting streams waking together against Graph's 5 req / 10s
// sliding window (with minor arrival jitter) must not provoke HTTP 429s.
func TestReportingLimiterRespectsSlidingWindowUnderConcurrentCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &slidingWindowServer{
			limit:  5,
			window: 10 * time.Second,
			// Alternate 100ms / 0ms arrival latency so zero-margin 2.000s
			// pacing trips the 10.000s sliding window on req i+5 - req i.
			jitter: func(seq int) time.Duration {
				if seq%2 == 1 {
					return 100 * time.Millisecond
				}
				return 0
			},
		}
		client := newGraphHTTPClient(Options{
			Limiter:       NewWorkloadLimiter(),
			TenantID:      "tenant-a",
			baseTransport: srv,
		})

		const (
			streams      = 5
			pagesPerTick = 4
		)
		var wg sync.WaitGroup
		for range streams {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range pagesPerTick {
					resp, err := client.Get("https://graph.microsoft.com/v1.0/auditLogs/signIns")
					if err != nil {
						t.Errorf("GET signIns: %v", err)
						return
					}
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Errorf("status = %d, want 200", resp.StatusCode)
						return
					}
				}
			}()
		}
		wg.Wait()

		wantPages := int32(streams * pagesPerTick)
		if got := srv.accepted.Load(); got != wantPages {
			t.Errorf("accepted = %d, want %d", got, wantPages)
		}
		if got := srv.rejected.Load(); got != 0 {
			t.Errorf("http_429 = %d, want 0 against 5 req / 10s sliding window", got)
		}
	})
}

// TestTransport429NoDoubleBackoff is the #1152 regression for stacked 429
// backoff: Kiota's RetryHandler already applies exponential backoff with jitter
// when Retry-After is absent, so rateLimitTransport must not sleep an
// additional backoff on top of it or sleep after the final exhausted attempt.
func TestTransport429NoDoubleBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		srv := rawRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    req,
			}, nil
		})

		var mu sync.Mutex
		var recorded []AttemptTiming
		client := newGraphHTTPClient(Options{
			Limiter:           NewWorkloadLimiter(),
			TenantID:          "tenant-a",
			RetryDelaySeconds: 3,
			MaxRetries:        1,
			baseTransport:     srv,
			OnAttempt: func(a AttemptTiming) {
				mu.Lock()
				recorded = append(recorded, a)
				mu.Unlock()
			},
		})

		start := time.Now()
		resp, err := client.Get("https://graph.microsoft.com/v1.0/users")
		if err != nil {
			t.Fatalf("GET users: %v", err)
		}
		_ = resp.Body.Close()
		elapsed := time.Since(start)

		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", resp.StatusCode)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2 (initial + 1 retry)", got)
		}
		if len(recorded) != 2 {
			t.Fatalf("recorded attempts = %d, want 2", len(recorded))
		}
		for i, a := range recorded {
			if a.ThrottleBackoff != 0 {
				t.Errorf("attempt %d recorded inner ThrottleBackoff = %s, want 0 (Kiota RetryHandler owns backoff)", i, a.ThrottleBackoff)
			}
		}
		// Kiota's first retry delay for DelaySeconds=3 is 3s + jitter in [0, 1s).
		// Double backoff (inner 0.5-1s on attempt 0 + inner 1-2s on final attempt 1)
		// pushes total elapsed to 4.5s-7.0s.
		if elapsed < 3*time.Second || elapsed > 4*time.Second {
			t.Errorf("elapsed = %s, want within [3s, 4s] (single Kiota backoff, no stacked inner sleep)", elapsed)
		}
	})
}
