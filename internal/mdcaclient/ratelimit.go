package mdcaclient

import (
	"golang.org/x/time/rate"

	"github.com/rknightion/graph2otel/internal/adminhttp"
)

// DefaultRequestsPerMinute is the MDCA API's documented quota: 30 requests per
// minute PER TENANT, across the WHOLE MDCA API. That last part matters — the
// budget is shared with anything else this tenant runs against MDCA (e.g. the
// n8n Cloud Discovery uploader), so graph2otel must stay well under it rather
// than assume it has the ceiling to itself. Responses are also capped at 100
// items, but that is a paging concern, not a rate one.
const DefaultRequestsPerMinute = 30

// defaultBurst is deliberately small (a handful of pages), matching the tight
// 30/min ceiling — a large burst would let one collection tick spend the whole
// minute's budget at once.
const defaultBurst = 5

// Limiter holds one client-side token bucket per tenant, created lazily. A nil
// *Limiter is valid and never gates, so rate limiting stays optional at the
// call site.
type Limiter = adminhttp.TenantLimiter

// NewLimiter returns a Limiter enforcing DefaultRequestsPerMinute per tenant.
func NewLimiter() *Limiter {
	return adminhttp.NewTenantLimiter(rate.Limit(DefaultRequestsPerMinute)/rate.Limit(60), defaultBurst)
}
