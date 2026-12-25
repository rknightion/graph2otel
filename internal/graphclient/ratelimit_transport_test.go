package graphclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// TestRateLimitTransportObservesThrottleHeaders drives the transport against a
// 429 response carrying both a Retry-After (so the transport's own backoff
// sleep is skipped — this test is only about the self-obs signals, not
// timing) and the x-ms-throttle-* hint headers, and asserts the counter +
// gauge land with bounded (workload, tenant_id) attributes.
func TestRateLimitTransportObservesThrottleHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerRetryAfter, "0.01")
		w.Header().Set(headerThrottleLimitPercentage, "87.5")
		w.Header().Set(headerThrottleScope, "Tenant")
		w.Header().Set(headerThrottleInformation, "reason=\"tenant throttled\"")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	rec := telemetrytest.New()
	rt := &rateLimitTransport{
		next:     http.DefaultTransport,
		tenantID: "tenant-a",
		emitter:  rec.Emitter(),
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/auditLogs/signIns", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}

	counters := rec.MetricPoints(metricThrottleCount)
	if len(counters) != 1 {
		t.Fatalf("throttle count points = %d, want 1: %+v", len(counters), counters)
	}
	if got := counters[0].Value; got != 1 {
		t.Errorf("throttle count value = %v, want 1", got)
	}
	if got := counters[0].Attrs[attrWorkload]; got != string(WorkloadReporting) {
		t.Errorf("throttle count workload attr = %q, want %q", got, WorkloadReporting)
	}
	if got := counters[0].Attrs[attrTenantID]; got != "tenant-a" {
		t.Errorf("throttle count tenant_id attr = %q, want %q", got, "tenant-a")
	}
	// Bounded attrs only: exactly workload + tenant_id.
	if len(counters[0].Attrs) != 2 {
		t.Errorf("throttle count attrs = %+v, want exactly {workload, tenant_id}", counters[0].Attrs)
	}

	gauges := rec.MetricPoints(metricThrottleLimitPercentage)
	if len(gauges) != 1 {
		t.Fatalf("throttle limit_percentage points = %d, want 1: %+v", len(gauges), gauges)
	}
	if got := gauges[0].Value; got != 87.5 {
		t.Errorf("throttle limit_percentage value = %v, want 87.5", got)
	}
}

// TestRateLimitTransportDoesNotSleepOn429WithoutRetryAfter asserts the inner
// transport returns a 429 immediately rather than stacking its own sleep on
// top of Kiota's RetryHandler (which already backs off exponentially with
// jitter when Retry-After is absent; #1152).
func TestRateLimitTransportDoesNotSleepOn429WithoutRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	rt := &rateLimitTransport{
		next:     http.DefaultTransport,
		tenantID: "tenant-a",
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/users", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	start := time.Now()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	// Without an inner sleep, a loopback 429 returns in milliseconds rather
	// than sleeping the old 0.5-1s NewBackoff() delay.
	if elapsed := time.Since(start); elapsed >= 250*time.Millisecond {
		t.Errorf("RoundTrip took %s, want < 250ms (no inner 429 sleep; Kiota RetryHandler owns backoff)", elapsed)
	}
}

// TestRateLimitTransportGatesThroughLimiter asserts the transport calls
// through to the WorkloadLimiter before forwarding: a pre-exhausted bucket
// with a short-deadline context yields the limiter's error rather than a
// round-tripped request.
func TestRateLimitTransportGatesThroughLimiter(t *testing.T) {
	var served bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	limiter := NewWorkloadLimiter()
	// Drain the IPC burst (capacity 1) up front.
	if err := limiter.Wait(context.Background(), "tenant-a", WorkloadIPC); err != nil {
		t.Fatalf("priming wait: %v", err)
	}

	rt := &rateLimitTransport{
		next:     http.DefaultTransport,
		limiter:  limiter,
		tenantID: "tenant-a",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/identityProtection/riskyUsers", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if _, err := rt.RoundTrip(req); err == nil {
		t.Error("RoundTrip did not block on an exhausted limiter bucket")
	}
	if served {
		t.Error("request reached the server despite the limiter being exhausted")
	}
}

func TestRateLimitTransportOnAttemptRecordsTimings(t *testing.T) {
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		time.Sleep(15 * time.Millisecond)
		if attempts == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var recorded []AttemptTiming
	limiter := NewWorkloadLimiter()
	rt := &rateLimitTransport{
		next:      http.DefaultTransport,
		limiter:   limiter,
		tenantID:  "tenant-obs",
		onAttempt: func(a AttemptTiming) { recorded = append(recorded, a) },
	}

	req1, err := http.NewRequest(http.MethodGet, srv.URL+"/auditLogs/signIns", nil)
	if err != nil {
		t.Fatalf("build req1: %v", err)
	}
	resp1, err := rt.RoundTrip(req1)
	if err != nil {
		t.Fatalf("req1 RoundTrip: %v", err)
	}
	resp1.Body.Close()

	req2, err := http.NewRequest(http.MethodGet, srv.URL+"/users", nil)
	if err != nil {
		t.Fatalf("build req2: %v", err)
	}
	req2.Header.Set(headerRetryAttempt, "1")
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("req2 RoundTrip: %v", err)
	}
	resp2.Body.Close()

	// Exhaust IPC burst (1) and force a limiter deadline failure.
	if err := limiter.Wait(context.Background(), "tenant-obs", WorkloadIPC); err != nil {
		t.Fatalf("prime IPC: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req3, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/identityProtection/riskyUsers", nil)
	if err != nil {
		t.Fatalf("build req3: %v", err)
	}
	if _, err := rt.RoundTrip(req3); err == nil {
		t.Fatal("req3 unexpectedly succeeded against exhausted IPC limiter")
	}

	if len(recorded) != 3 {
		t.Fatalf("recorded attempts = %d, want 3", len(recorded))
	}
	if recorded[0].StatusCode != http.StatusTooManyRequests || recorded[0].Workload != WorkloadReporting ||
		recorded[0].NetworkRTT < 10*time.Millisecond || recorded[0].ThrottleBackoff != 0 {
		t.Errorf("attempt 0 = %+v, want 429 reporting with >=10ms RTT and 0 inner backoff", recorded[0])
	}
	if recorded[1].StatusCode != http.StatusOK || recorded[1].RetryAttempt != 1 ||
		recorded[1].NetworkRTT < 10*time.Millisecond || recorded[1].ThrottleBackoff != 0 {
		t.Errorf("attempt 1 = %+v, want 200 retry=1 with >=10ms RTT and 0 backoff", recorded[1])
	}
	if recorded[2].Err == nil || recorded[2].StatusCode != 0 || recorded[2].Workload != WorkloadIPC {
		t.Errorf("attempt 2 = %+v, want IPC limiter error with status 0", recorded[2])
	}
}
