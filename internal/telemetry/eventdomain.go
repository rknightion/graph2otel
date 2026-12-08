package telemetry

import (
	"slices"
	"strings"

	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"

	telesemconv "github.com/rknightion/graph2otel/internal/telemetry/semconv"
)

// This file owns graph2otel's log event-DOMAIN split (#402).
//
// # Why a resource attribute, and why it forces a provider per domain
//
// Grafana Loki will only promote a RESOURCE attribute to a stream label. A
// single hot stream carrying every log this process emits shards on write and
// is expensive to query by kind, so #402 asks for one coarse dimension —
// graph2otel.event_domain — that an operator can select on.
//
// In the OpenTelemetry Go SDK a resource belongs to the LoggerProvider, not to
// the record: sdklog.Record has a Resource() getter and NO setter, because the
// resource is stamped by the provider that created the logger. So a resource
// attribute that VARIES per record — which is the entire point of this one —
// cannot be set on the record. The only way to vary it inside the SDK's model
// is to build one LoggerProvider per value. That is what provider.go does, and
// it is why this set must be CLOSED and known at startup: a provider is
// constructed per value before any record exists, so the set can never be
// discovered from the data.
//
// The alternative routes were considered and rejected on #402: partitioning
// ResourceLogs inside the vendored third_party/otlploghttp fork (fast to ship,
// expensive to own through an upstream rebase), and lifting the attribute in a
// downstream collector hop (not a repo change, and there is no collector hop).
//
// # Why the first name segment
//
// Domain derivation is deliberately identical to internal/signalcatalog's
// domainOf — the first dot-separated segment of the event name. That is not a
// coincidence to be tidied away: the catalog is the artifact the closed-set
// test checks this file against, and two different derivations would let a
// record be ROUTED to one domain while being CATALOGED under another, which
// is worse than having no split at all. The segments are exactly the telemetry
// namespaces in reference/telemetry-model.md (entra / intune / m365 / purview /
// defender / mdca for domain signals, graph2otel for self-observability), so
// the split costs no new naming decision.
//
// This attribute rides the LOGS resource only. It is deliberately absent from
// the metrics resource: a resource attribute participates in metric series
// identity, and splitting the metrics resource would fork every self-obs series
// by domain for no query benefit (#82).

// ResourceAttrEventDomain is the logs-resource attribute key carrying the
// coarse event domain. Namespaced under graph2otel.* because it describes the
// producing process's own partitioning of its output, not anything Microsoft
// returned.
const ResourceAttrEventDomain = "graph2otel.event_domain"

// EventDomainOther is the fallback domain for an event name whose namespace is
// not in the closed set below.
//
// It exists for a runtime reason a closed set cannot cover on its own: an
// uncataloged or malformed event name must still be EMITTED. Every record is
// produced by some LoggerProvider and therefore necessarily carries some
// resource, so there is no "unrouted" state available — the choice is between a
// named bucket and dropping the record, and dropping would make a new
// collector silently invisible. TestEventDomainsIsClosedAndCoversTheCatalogue
// asserts that nothing cataloged actually lands here, so a value appearing in
// this bucket in production means a genuinely new namespace shipped without
// updating eventDomains.
const EventDomainOther = "other"

// eventDomains is the closed set of domains a LoggerProvider is built for. Kept
// sorted to match the catalog's own ordering, which makes a diff between the
// two readable.
//
// Adding a collector in a NEW top-level namespace means adding it here in the
// same commit; the catalog test fails loudly otherwise.
var eventDomains = []string{
	"defender",
	"entra",
	"graph2otel",
	"intune",
	"m365",
	"mdca",
	"purview",
	"teams",
	EventDomainOther,
}

// EventDomains returns the closed domain set, including the fallback. The
// caller receives a copy: provider construction ranges over this to build one
// LoggerProvider per value, and a shared backing array would let a caller
// silently reorder or corrupt the routing table.
func EventDomains() []string { return slices.Clone(eventDomains) }

// EventDomain maps an event name to its domain, falling back to
// EventDomainOther for anything outside the closed set. Derivation matches
// internal/signalcatalog's domainOf exactly — see the file comment for why that
// is load-bearing rather than incidental.
func EventDomain(name string) string {
	i := strings.IndexByte(name, '.')
	if i <= 0 {
		return EventDomainOther
	}
	d := name[:i]
	if !slices.Contains(eventDomains, d) {
		return EventDomainOther
	}
	return d
}

// newDomainLoggerProviders builds the resource stampers for the shared log
// queue. Resource isolation does not give each domain a separate backlog:
// combined, queued and in-flight logs must fit the 32 MiB allowance within the
// reference deployment's 256 MiB memory cap and 230 MiB Go memory limit.
func newDomainLoggerProviders(base *resource.Resource, q *logQueue) (map[string]*sdklog.LoggerProvider, map[string]log.Logger) {
	domains := EventDomains()
	lps := make(map[string]*sdklog.LoggerProvider, len(domains))
	loggers := make(map[string]log.Logger, len(domains))
	for _, d := range domains {
		// resource.Merge's SECOND argument wins on key conflict, and the
		// domain must win — but base is otherwise preserved whole, because it
		// carries service.name/service.version and everything else that
		// identifies this process. Building a fresh resource per domain
		// instead would silently drop all of it.
		res, err := resource.Merge(base, resource.NewSchemaless(telesemconv.EventDomainKey.String(d)))
		if err != nil {
			// Merge only errors on conflicting schema URLs. Falling back to
			// base means this domain's records lose the routing label but are
			// still emitted with correct identity — degraded, not lost.
			res = base
		}
		lp := sdklog.NewLoggerProvider(
			sdklog.WithResource(res),
			sdklog.WithProcessor(&logCapture{batch: &q.batch}),
		)
		lps[d] = lp
		loggers[d] = lp.Logger(scopeName)
	}
	return lps, loggers
}
