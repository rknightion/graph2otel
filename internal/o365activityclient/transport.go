package o365activityclient

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/adminhttp"
	"github.com/rknightion/graph2otel/internal/graphclient"
)

// Self-observability metric names, in the graph2otel.* namespace reserved for
// graph2otel's own health signals (never entra.*/intune.*/m365.* domain data).
//
// They are namespaced under o365activity rather than reusing graphclient's
// identically-shaped metrics on purpose: OTEL instruments are cached by name
// and the FIRST registration's description wins, so two packages registering
// one name with different descriptions produces whichever description happened
// to be created first. Distinct names keep both descriptions honest, and the
// two transports' latencies are worth separating anyway — this API's quota and
// failure modes have nothing to do with Graph's.
const (
	metricHTTPClientDuration = "graph2otel.o365activity.http.client.request.duration"
	metricHTTPClient4xx      = "graph2otel.o365activity.http_4xx"
	metricHTTPClient5xx      = "graph2otel.o365activity.http_5xx"
	metricThrottleCount      = "graph2otel.o365activity.throttle.count"

	attrHTTPStatusCode = adminhttp.AttrHTTPStatusCode
	attrOperation      = "o365.operation"
	attrTenantID       = adminhttp.AttrTenantID
)

// defaultHTTPClientTimeout bounds one attempt. Content blobs are aggregations
// of audit records, so this is generous rather than tight.
const defaultHTTPClientTimeout = 100 * time.Second

var durationBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Operation is the bounded classification of a request URL, used as a metric
// attribute.
//
// It exists to make a cardinality bug impossible rather than merely unlikely: a
// content-fetch URL ends in an opaque contentId, so using the request path as
// an attribute would mint one metric series per blob — a series that receives
// exactly one sample, ever. See the cardinality rule in reference/telemetry-model.md.
// Every URL collapses to one of the constants below.
type Operation string

const (
	OpSubscriptionsStart         Operation = "subscriptions/start"
	OpSubscriptionsStop          Operation = "subscriptions/stop"
	OpSubscriptionsList          Operation = "subscriptions/list"
	OpSubscriptionsContent       Operation = "subscriptions/content"
	OpSubscriptionsNotifications Operation = "subscriptions/notifications"
	// OpContentFetch is a GET of a content blob. Deliberately a constant rather
	// than the path: the path embeds the contentId.
	OpContentFetch Operation = "content.fetch"
	// OpResourcesDLPSensitiveTypes is the sensitive-information-type name lookup.
	OpResourcesDLPSensitiveTypes Operation = "resources/dlpSensitiveTypes"
	// OpUnknown is anything unmatched — a bounded fallback, never the raw path.
	OpUnknown Operation = "unknown"
)

// operationRules maps a path substring to its Operation. Order matters: the
// first match wins, so more specific rules precede the general ones they nest
// under.
var operationRules = []struct {
	substr string
	op     Operation
}{
	{"/subscriptions/start", OpSubscriptionsStart},
	{"/subscriptions/stop", OpSubscriptionsStop},
	{"/subscriptions/list", OpSubscriptionsList},
	{"/subscriptions/content", OpSubscriptionsContent},
	{"/subscriptions/notifications", OpSubscriptionsNotifications},
	{"/resources/dlpSensitiveTypes", OpResourcesDLPSensitiveTypes},
	{"/activity/feed/audit/", OpContentFetch},
}

// ClassifyOperation maps a request URL path to its bounded Operation.
func ClassifyOperation(urlPath string) Operation {
	for _, r := range operationRules {
		if strings.Contains(urlPath, r.substr) {
			return r.op
		}
	}
	return OpUnknown
}

// newHTTPClient assembles the shared transport chain (see internal/adminhttp):
// retry, then instrumentation, then per-tenant rate limiting, then base.
//
// It stays off Kiota's default middleware chain because content blob URLs carry
// literal '$' separators that Graph's URL-rewriting middleware would rewrite.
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
			Duration: "Duration of an outbound Office 365 Management Activity API HTTP request.",
			HTTP4xx:  "Count of 4xx responses graph2otel received from its own outbound Office 365 Management Activity API calls.",
			HTTP5xx:  "Count of 5xx responses graph2otel received from its own outbound Office 365 Management Activity API calls.",
			Throttle: "Count of 429 throttle responses observed from the Office 365 Management Activity API.",
		},
		DurationBuckets:    durationBuckets,
		LabelAttr:          attrOperation,
		Label:              func(req *http.Request) string { return string(ClassifyOperation(req.URL.Path)) },
		ThrottleLogMessage: "o365 management activity API throttle response",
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
