package o365activityclient

import (
	"golang.org/x/time/rate"

	"github.com/rknightion/graph2otel/internal/adminhttp"
)

// DefaultRequestsPerMinute is the Management Activity API's documented baseline
// quota: 2,000 requests per minute PER TENANT.
//
// Two things make this ceiling unlike Graph's (see internal/graphclient):
// it is allocated per tenant rather than shared across a publisher's customers,
// and it is far looser than any Graph workload ceiling. Microsoft also describes
// it as a baseline rather than a fixed limit — E5 organizations get roughly
// twice as much, and the real value flexes with seat count — so treating 2,000
// as the ceiling is deliberately conservative: the worst case is that graph2otel
// under-uses a quota it was granted, never that it exceeds one it was not.
const DefaultRequestsPerMinute = 2000

// Limiter holds one client-side token bucket per tenant, created lazily. It is
// the proactive gate that keeps graph2otel inside the documented quota rather
// than discovering the ceiling by collecting AF429s.
//
// A nil *Limiter is valid and never gates, so rate limiting stays optional at
// the call site.
type Limiter = adminhttp.TenantLimiter

// NewLimiter returns a Limiter enforcing the documented DefaultRequestsPerMinute
// per tenant.
func NewLimiter() *Limiter {
	return adminhttp.NewTenantLimiter(rate.Limit(DefaultRequestsPerMinute)/rate.Limit(60), DefaultRequestsPerMinute)
}
