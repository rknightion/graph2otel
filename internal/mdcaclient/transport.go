package mdcaclient

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/adminhttp"
	"github.com/rknightion/graph2otel/internal/graphclient"
)

// Self-observability metric names, in the graph2otel.* namespace reserved for
// graph2otel's own health signals (never entra.*/intune.*/m365.*/mdca.* domain
// data — mdca.* is the DOMAIN namespace for the discovery-parse signal itself).
//
// They are namespaced under mdca rather than reusing o365activity's or
// graphclient's identically-shaped metrics on purpose: OTEL instruments are
// cached by name and the FIRST registration's description wins, so two packages
// registering one name with different descriptions produce whichever was created
// first. Distinct names keep every description honest.
const (
	metricHTTPClientDuration = "graph2otel.mdca.http.client.request.duration"
	metricHTTPClient4xx      = "graph2otel.mdca.http_4xx"
	metricHTTPClient5xx      = "graph2otel.mdca.http_5xx"
	metricThrottleCount      = "graph2otel.mdca.throttle.count"

	attrOperation = "mdca.operation"
)

// defaultHTTPClientTimeout bounds one attempt. A governance page is small (<=100
// records), so this is generous rather than tight.
const defaultHTTPClientTimeout = 60 * time.Second

var durationBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Operation is the bounded classification of a request URL, used as a metric
// attribute so a per-request URL never becomes a metric series.
type Operation string

const (
	// OpGovernance is a governance-log query. It is the only operation this
	// package makes today.
	OpGovernance Operation = "governance"
	// OpUnknown is anything unmatched — a bounded fallback, never the raw path.
	OpUnknown Operation = "unknown"
)

// ClassifyOperation maps a request URL path to its bounded Operation.
func ClassifyOperation(urlPath string) Operation {
	if strings.Contains(urlPath, "/api/v1/governance") {
		return OpGovernance
	}
	return OpUnknown
}

// newHTTPClient assembles the shared transport chain (see internal/adminhttp):
// retry, then instrumentation, then per-tenant rate limiting, then base.
func newHTTPClient(opts Options, tenantID string) *http.Client {
	backoff := graphclient.NewBackoff()
	if opts.retryBase > 0 {
		backoff.Base = opts.retryBase
		if backoff.Max < opts.retryBase {
			backoff.Max = opts.retryBase
		}
	}

	return adminhttp.NewClient(adminhttp.Config{
		Metrics: adminhttp.Metrics{
			Duration: metricHTTPClientDuration,
			HTTP4xx:  metricHTTPClient4xx,
			HTTP5xx:  metricHTTPClient5xx,
			Throttle: metricThrottleCount,
		},
		Descriptions: adminhttp.Descriptions{
			Duration: "Duration of an outbound Microsoft Defender for Cloud Apps API HTTP request.",
			HTTP4xx:  "Count of 4xx responses graph2otel received from its own outbound Microsoft Defender for Cloud Apps API calls.",
			HTTP5xx:  "Count of 5xx responses graph2otel received from its own outbound Microsoft Defender for Cloud Apps API calls.",
			Throttle: "Count of 429 throttle responses observed from the Microsoft Defender for Cloud Apps API.",
		},
		DurationBuckets:    durationBuckets,
		LabelAttr:          attrOperation,
		Label:              func(req *http.Request) string { return string(ClassifyOperation(req.URL.Path)) },
		ThrottleLogMessage: "mdca API throttle response",
		ThrottleLogKey:     "operation",
		RefuseRedirects:    true,
		Emitter:            opts.Emitter,
		TenantID:           tenantID,
		Limiter:            opts.Limiter.ForTenant(tenantID),
		Logger:             slog.Default(),
		Timeout:            defaultHTTPClientTimeout,
		BaseTransport:      opts.baseTransport,
		Retry: &adminhttp.RetryConfig{
			MaxRetries: opts.MaxRetries,
			Backoff:    backoff,
		},
	})
}
