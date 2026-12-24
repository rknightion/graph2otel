package adminhttp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

func TestTenantLimiterBlocksBeyondBurst(t *testing.T) {
	l := NewTenantLimiter(rate.Every(10*time.Millisecond), 1)

	start := time.Now()
	for i := range 3 {
		if err := l.Wait(context.Background(), "tenant-a"); err != nil {
			t.Fatalf("Wait %d: %v", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Errorf("3 Waits took %v, want >= 20ms", elapsed)
	}
}

func TestTenantLimiterIsPerTenant(t *testing.T) {
	l := NewTenantLimiter(rate.Every(time.Hour), 1)

	if err := l.Wait(context.Background(), "tenant-a"); err != nil {
		t.Fatalf("Wait(tenant-a): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx, "tenant-b"); err != nil {
		t.Errorf("Wait(tenant-b) = %v, want nil (buckets must be per tenant)", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := l.Wait(ctx2, "tenant-a"); err == nil {
		t.Error("Wait(tenant-a) = nil, want deadline error on drained bucket")
	}
}

func TestTenantLimiterReusesBucketPerTenant(t *testing.T) {
	l := NewTenantLimiter(rate.Limit(10), 5)
	first, second := l.ForTenant("tenant-a"), l.ForTenant("tenant-a")
	if first != second {
		t.Error("ForTenant returned a new bucket for the same tenant")
	}
	other := l.ForTenant("tenant-b")
	if first == other {
		t.Error("ForTenant returned the same bucket for different tenants")
	}
}

func TestTenantLimiterWaitHonorsContext(t *testing.T) {
	l := NewTenantLimiter(rate.Every(time.Hour), 1)
	if err := l.Wait(context.Background(), "tenant-a"); err != nil {
		t.Fatalf("priming Wait: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Wait(ctx, "tenant-a"); err == nil {
		t.Error("Wait with canceled context = nil, want error")
	}
}

func TestNilTenantLimiterNeverBlocks(t *testing.T) {
	var l *TenantLimiter
	if got := l.ForTenant("tenant-a"); got != nil {
		t.Errorf("(*TenantLimiter)(nil).ForTenant = %v, want nil", got)
	}
	if err := l.Wait(context.Background(), "tenant-a"); err != nil {
		t.Errorf("(*TenantLimiter)(nil).Wait = %v, want nil", err)
	}
}

func TestTenantLimiterForTenantGatesClientRequests(t *testing.T) {
	l := NewTenantLimiter(rate.Every(20*time.Millisecond), 1)
	cfg := testConfig(telemetrytest.New(), l.ForTenant("tenant-a"))
	cfg.BaseTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	})
	client := NewClient(cfg)

	start := time.Now()
	doGet(t, client, "https://example.test/resource", "x")
	doGet(t, client, "https://example.test/resource", "x")
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("2 requests took %v, want >= 15ms", elapsed)
	}
}
