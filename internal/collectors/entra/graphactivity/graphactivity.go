// Package graphactivity is the MicrosoftGraphActivityLogs source: one OTLP log
// record per Microsoft Graph API call made against the tenant, read from Azure
// Storage rather than from Graph (#89).
//
// This is THE signal that justifies the whole blob-ingest path. Graph has no
// endpoint for its own API-call telemetry — none, permanently — so this data
// exists only as Azure Monitor diagnostic-settings output. It is also the bulk
// of the traffic: ~150,000 rows and ~70% of billable volume per 7 days on a
// small tenant, dwarfing every category graph2otel can poll.
//
// What it answers, which nothing else does: which app or user called which Graph
// endpoint, with which permissions, from where, and what came back. That makes
// it the audit trail for token misuse, over-permissioned apps, and
// enumeration-shaped reconnaissance against the directory.
//
// Cardinality (INVERTED from the metric collectors, as for every log source):
// per-entity detail — the caller's app id, service principal, IP, the request
// URI with a UPN embedded in it — belongs here as structured log attributes.
// None of it may ever become a metric label. This package emits no metrics; the
// question of deriving bounded aggregates from these events is #128's, and is
// deliberately not answered here.
package graphactivity

import (
	"fmt"
	"math"
	"net/url"
	"time"

	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	// collectorName is the stable config/self-obs key.
	collectorName = "entra.graph_activity"
	// container is where Azure Monitor writes this category: the fixed
	// "insights-logs-" prefix plus the diagnostic-settings category name,
	// lowercased.
	container = "insights-logs-microsoftgraphactivitylogs"
	// eventName is the OTLP LogRecord EventName every record carries.
	eventName = "entra.graph_activity"
)

// blobPrefix returns the listing prefix for a tenant's records.
//
// This is "tenantId=<guid>/" and NOT the documented
// "resourceId=/tenants/<guid>/providers/microsoft.aadiam/..." form — verified
// live 2026-07-16 (#89). Every published Microsoft example is for a
// subscription-scoped resource; a TENANT-level (microsoft.aadiam) diagnostic
// setting uses the tenantId= form instead. Coding to the docs produces a
// collector that lists zero blobs and reports success forever, which is the
// single most likely way this silently breaks.
func blobPrefix(tenantID string) string {
	return "tenantId=" + tenantID + "/"
}

// newCollector builds the MicrosoftGraphActivityLogs blob collector for a tenant.
func newCollector(d collectors.BlobDeps) collector.SnapshotCollector {
	cfg := blobpipeline.ContainerConfig{
		Container:     container,
		Prefix:        blobPrefix(d.TenantID),
		Map:           mapActivity,
		CollectorName: collectorName,
		// exclude_self (#154): drop this tenant's own polling exhaust. MGAL carries
		// the caller's appId, so it is in scope; the filter compares callerAppID
		// against the poller's proved authenticated application ID and no-ops when
		// either filtering is off or that proof is unavailable.
		ExcludeSelf:  d.ExcludeSelf,
		SelfClientID: d.SelfClientID,
		SelfAppID:    callerAppID,
		// Derive the bounded request counter + native histograms (#128/#186) and
		// the normalized-endpoint counter (#185), gated so a backfilled call is
		// never credited to now. A fresh deriver per collector instance owns the
		// endpoint path-cap state. RecencyWindow comes from the tenant's config
		// (default 20m); the gate lives in the pipeline, not here.
		Derive:        newActivityDeriver().derive,
		RecencyWindow: d.MetricRecencyWindow,
	}
	c := blobpipeline.NewBlobCollector(collectorName, blobpipeline.MetricDerivingInterval, d.TenantID, cfg, d.Source, d.Store, d.Logger)
	c.ProfileMembership = collector.ProfileGraph
	return c
}

// deriveActivity emits the bounded request counter for one MGAL record. Only
// bounded, tenant-shaped labels (#112) — method, response status, caller
// identity type, replay flag. Per-entity fields (appId, URI, IP, ids) stay
// log-only in mapActivity and never appear here.
func deriveActivity(rec map[string]any, _ telemetry.Event) []blobpipeline.MetricPoint {
	props := collectors.Nested(rec, "properties")
	if props == nil {
		return nil
	}
	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrRequestMethod, collectors.Str(props, "requestMethod"))
	telemetry.SetStr(attrs, semconv.AttrIdentityType, collectors.Str(props, "C_Idtyp"))
	status, _ := intOf(props, "responseStatusCode")
	attrs[semconv.AttrResponseStatusCode] = status
	replay, _ := props["isReplay"].(bool)
	attrs[semconv.AttrIsReplay] = replay // always present -> stable series shape

	pts := []blobpipeline.MetricPoint{{
		Name:  "entra.graph_activity.requests",
		Kind:  blobpipeline.MetricCounter,
		Unit:  "{request}",
		Desc:  "Microsoft Graph API calls against the tenant, by method, response status, caller identity type, and replay flag (#128).",
		Value: 1,
		Attrs: attrs,
	}}

	// Native-histogram distributions of Azure's SERVER-side timing/size of every
	// app's Graph calls tenant-wide (#186) — a different population from our own
	// client-side graph2otel.http.client.request.duration (poll only). Labeled by
	// method alone: the per-entity detail stays on the log twin. Base-2
	// exponential aggregation is supplied by a View (provider.go).
	methodAttrs := telemetry.Attrs{}
	telemetry.SetStr(methodAttrs, semconv.AttrRequestMethod, collectors.Str(props, "requestMethod"))
	if ms, ok := durationMillis(props); ok {
		pts = append(pts, blobpipeline.MetricPoint{
			Name:  "entra.graph_activity.request.duration",
			Kind:  blobpipeline.MetricNativeHistogram,
			Unit:  "ms",
			Desc:  "Server-side duration of Microsoft Graph API calls against the tenant, by method (#186).",
			Value: ms,
			Attrs: methodAttrs,
		})
	}
	if sz, ok := intOf(props, "responseSizeBytes"); ok {
		pts = append(pts, blobpipeline.MetricPoint{
			Name:  "entra.graph_activity.response.size",
			Kind:  blobpipeline.MetricNativeHistogram,
			Unit:  "By",
			Desc:  "Response size of Microsoft Graph API calls against the tenant, by method (#186).",
			Value: float64(sz),
			Attrs: methodAttrs,
		})
	}
	return pts
}

// callerAppID returns the appId of the app that made this Graph call, read from
// the properties object. It is the single definition of where the caller appId
// lives, shared by mapActivity (which labels every record with it) and the
// exclude_self filter (#154) — so the filter can never compare a different field
// than the one the record ships. Verified live: this appId equals the poller's
// authenticated application ID (14,404 MGAL records matched, #154).
func callerAppID(rec map[string]any) string {
	return collectors.Str(collectors.Nested(rec, "properties"), "appId")
}

// mapActivity turns one raw MicrosoftGraphActivityLogs record into its OTLP log
// Event. It returns false for a record with no properties object — there is
// nothing useful to say about it, and blobpipeline still consumes the bytes so a
// rejected record never stalls the cursor.
//
// Every field read here was verified against a 335-record live sample
// (2026-07-16); nothing below is inferred from documentation.
func mapActivity(rec map[string]any) (telemetry.Event, bool) {
	props := collectors.Nested(rec, "properties")
	if props == nil {
		return telemetry.Event{}, false
	}

	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrRequestId, collectors.Str(props, "requestId"))
	telemetry.SetStr(attrs, semconv.AttrOperationId, collectors.Str(props, "operationId"))
	telemetry.SetStr(attrs, semconv.AttrClientRequestId, collectors.Str(props, "clientRequestId"))
	telemetry.SetStr(attrs, semconv.AttrCorrelationId, collectors.Str(rec, "correlationId"))
	telemetry.SetStr(attrs, semconv.AttrSignInActivityId, collectors.Str(props, "signInActivityId"))

	telemetry.SetStr(attrs, semconv.AttrRequestMethod, collectors.Str(props, "requestMethod"))
	telemetry.SetStr(attrs, semconv.AttrRequestUri, collectors.Str(props, "requestUri"))
	telemetry.SetStr(attrs, semconv.AttrApiVersion, collectors.Str(props, "apiVersion"))
	telemetry.SetStr(attrs, semconv.AttrUserAgent, collectors.Str(props, "userAgent"))

	// Numbers come from properties, never from the top level: the SAME record
	// carries durationMs as a string ("497815") at the top and as an int
	// (497815) here (in ticks of 100 ns: see durationMillis). The top-level resultSignature is likewise a stringified
	// status code.
	status, hasStatus := intOf(props, "responseStatusCode")
	if hasStatus {
		attrs[semconv.AttrResponseStatusCode] = status
	}
	if ms, ok := durationMillis(props); ok {
		attrs[semconv.AttrDurationMs] = int(math.Round(ms))
	}
	if v, ok := intOf(props, "responseSizeBytes"); ok {
		attrs[semconv.AttrResponseSizeBytes] = v
	}

	// Caller identity. A call is either app-only (servicePrincipalId) or
	// delegated (userId) — never both — and C_Idtyp says which.
	telemetry.SetStr(attrs, semconv.AttrAppId, callerAppID(rec))
	telemetry.SetStr(attrs, semconv.AttrServicePrincipalId, collectors.Str(props, "servicePrincipalId"))
	telemetry.SetStr(attrs, semconv.AttrUserId, collectors.Str(props, "userId"))
	telemetry.SetStr(attrs, semconv.AttrUserPrincipalObjectId, collectors.Str(props, "UserPrincipalObjectID"))
	telemetry.SetStr(attrs, semconv.AttrIdentityType, collectors.Str(props, "C_Idtyp"))
	telemetry.SetStr(attrs, semconv.AttrIdentityProvider, collectors.Str(props, "identityProvider"))
	telemetry.SetStr(attrs, semconv.AttrTokenIssuedAt, collectors.Str(props, "tokenIssuedAt"))

	// roles/scopes/wids arrive space-separated in one string. Splitting them
	// makes "which app used which permission" a filter rather than a substring
	// search.
	telemetry.SetList(attrs, semconv.AttrRoles, collectors.Str(props, "roles"))
	telemetry.SetList(attrs, semconv.AttrScopes, collectors.Str(props, "scopes"))
	telemetry.SetList(attrs, semconv.AttrWids, collectors.Str(props, "wids"))

	ip := collectors.Str(props, "ipAddress")
	if ip == "" {
		ip = collectors.Str(rec, "callerIpAddress")
	}
	telemetry.SetStr(attrs, semconv.AttrCallerIpAddress, ip)
	telemetry.SetStr(attrs, semconv.AttrLocation, collectors.Str(rec, "location"))
	if v, ok := props["isReplay"].(bool); ok {
		attrs[semconv.AttrIsReplay] = v
	}

	return telemetry.Event{
		Name:      eventName,
		Body:      body(props, status),
		Severity:  severity(status),
		Timestamp: eventTime(rec, props),
		Attrs:     attrs,
	}, true
}

// severity maps the HTTP status of the Graph call.
//
// It deliberately ignores the record's own `level` field: that is
// "Informational" on EVERY record, including the 500s (verified across a
// 335-record sample spanning 200/201/204/400/401/403/404/500). Trusting it would
// mark every server error INFO, permanently. This is also why a shared
// severity mapper across blob categories would be wrong — SignInLogs encodes
// level as a numeric string ("4") instead.
func severity(status int) telemetry.Severity {
	switch {
	case status >= 500:
		return telemetry.SeverityError
	case status >= 400:
		return telemetry.SeverityWarn
	default:
		return telemetry.SeverityInfo
	}
}

// eventTime resolves the record's event time, preferring the top-level `time`
// and falling back to properties.timeGenerated, which carries the same instant.
// A zero timestamp would make the emitter stamp the record at ingest time,
// silently misplacing it — and these records are routinely backfilled hours
// late, so that is not a hypothetical.
func eventTime(rec, props map[string]any) time.Time {
	for _, raw := range []string{collectors.Str(rec, "time"), collectors.Str(props, "timeGenerated")} {
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t
		}
	}
	return time.Time{}
}

// body builds a short human-readable summary: the method, the request path
// (without the host or query string, which live in the request_uri attribute),
// the status, and how long it took.
func body(props map[string]any, status int) string {
	method := collectors.Str(props, "requestMethod")
	if method == "" {
		method = "?"
	}
	path := collectors.Str(props, "requestUri")
	if u, err := url.Parse(path); err == nil && u.Path != "" {
		path = u.Path
	}
	ms, _ := durationMillis(props)
	return fmt.Sprintf("%s %s -> %d (%.0fms)", method, path, status, ms)
}

// ticksPerMillisecond converts the record's durationMs field, which counts
// ticks of 100 ns despite its name. Microsoft documents DurationMs as
// milliseconds, but the wire disagrees (live-measured 2026-12-23): a call read
// 2,329,664 inside a collector run of 0.35 s, and the median for the poller's
// own calls read 1,048,148 against a client-side median of 156 ms, which fits
// 105 ms and cannot fit a second.
const ticksPerMillisecond = 10_000

// durationMillis returns the server-side duration of the call in milliseconds.
func durationMillis(props map[string]any) (float64, bool) {
	ticks, ok := props["durationMs"].(float64)
	return ticks / ticksPerMillisecond, ok
}

// --- small defensive accessors for untyped JSON ---

// intOf reads a JSON number (which decodes as float64) as an int.
func intOf(m map[string]any, key string) (int, bool) {
	f, ok := m[key].(float64)
	if !ok {
		return 0, false
	}
	return int(f), true
}

func init() {
	collectors.RegisterBlob(newCollector)
}

// Compile-time check that the collector satisfies the interface the scheduler
// type-switches on. Failing this would make it silently never run.
var _ = func() collector.SnapshotCollector {
	return newCollector(collectors.BlobDeps{})
}
