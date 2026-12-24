package adminhttp

import (
	"context"
	"sync"

	"golang.org/x/time/rate"
)

// TenantLimiter holds one client-side token bucket per tenant, created lazily.
// A nil *TenantLimiter is valid and never gates, so rate limiting stays
// optional at the call site.
type TenantLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	every    rate.Limit
	burst    int
}

// NewTenantLimiter returns a TenantLimiter enforcing every tokens per second
// with the given burst capacity independently for each tenant.
func NewTenantLimiter(every rate.Limit, burst int) *TenantLimiter {
	return &TenantLimiter{
		limiters: make(map[string]*rate.Limiter),
		every:    every,
		burst:    burst,
	}
}

// ForTenant returns tenantID's bucket, creating it on first use. A nil
// TenantLimiter returns nil, which disables gating when passed to
// Config.Limiter.
func (l *TenantLimiter) ForTenant(tenantID string) *rate.Limiter {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if lim, ok := l.limiters[tenantID]; ok {
		return lim
	}
	lim := rate.NewLimiter(l.every, l.burst)
	l.limiters[tenantID] = lim
	return lim
}

// Wait blocks until a token is available for tenantID's bucket, or until ctx is
// done. A nil TenantLimiter returns immediately.
func (l *TenantLimiter) Wait(ctx context.Context, tenantID string) error {
	if l == nil {
		return nil
	}
	return l.ForTenant(tenantID).Wait(ctx) //nolint:wrapcheck // rate.Limiter's ctx error is the useful one
}
