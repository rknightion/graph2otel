// Package activity is the Microsoft 365 unified-audit log source over the
// Office 365 Management Activity API — the subscribe/list/fetch content feed at
// manage.office.com, rather than Graph (#100).
//
// # Why this exists when m365.unified_audit already ships this signal
//
// Not for different data — for a STABLE transport. m365.unified_audit is
// Experimental for exactly one reason: POST /security/auditLog/queries is
// beta-only on a real tenant (live 2026-07-16: /v1.0 -> HTTP 404, /beta -> 201).
// This API is v1.0 stable, quotes 2,000 req/min per tenant rather than
// 429-ing on rapid query creation (#98), and is built for continuous SIEM
// ingest (subscription -> content blobs) instead of a >10-minute async query.
// Dropping the beta dependency IS the deliverable, which is why this collector
// is default-on and not Experimental.
//
// #100 was previously closed as "redundant" on a data-equivalence test ("same
// rows as the query API" — true) when the question was ingest fitness. That was
// the wrong question, and this package is the reopened answer.
//
// # This collector and m365.unified_audit are the SAME signal
//
// The Management API record IS the query API's auditData sub-object: the query
// API WRAPS the classic O365 Management schema, this API serves it RAW at the
// top level. (Same relationship as blob `properties` == the Graph resource, and
// the same conclusion as entra/signins' polled-vs-blob sources.) So both emit
// the SAME event name "m365.audit" with the SAME record Id, and are drop-in
// equivalents that dedupe against each other downstream on the `id` attribute.
//
// That equivalence is a CONTRACT, not a coincidence, and holding it up costs
// real work: the two sources disagree on the type of RecordType and UserType
// (int here, string there), on the casing of ClientIP, on where Workload lives,
// and on whether `service` exists at all. Both transports delegate classic
// audit mapping, severity, and body formatting to
// internal/collectors/m365/internal/auditmap.
//
// # User identity: two identifiers, two names, same meaning on both transports
//
// The classic schema carries TWO distinct user identifiers, and this collector
// and its twin name them identically (#151):
//
//	user_key <- classic UserKey  (an opaque key)
//	user_id  <- classic UserId   (usually a UPN, sometimes a sentinel)
//
// The trap is that the query API's top-level `userId` field is NOT the classic
// UserId — it is the classic UserKey, and its `userPrincipalName` is the classic
// UserId (live-verified 500/500, 2026-07-17). So on the twin the two fields are
// CROSSED between wire and attribute. Taking the wire names at face value
// produced #151: an attribute called `user_id` meaning UserKey on one transport
// and UserId on the other, with nothing on the record saying which. Both
// transports map to what the field CONTAINS, not what Microsoft calls it.
//
// `user_id` is deliberately NOT called `user_principal_name`, which is the name
// it carried until 2026-07-17. The classic UserId is UPN-shaped on only ~91% of
// live records — the rest are bare GUIDs, the literal "Not Available",
// "ServicePrincipal_<guid>", or a display name — so the old name asserted
// something false about roughly one record in eleven. `user_id` is what the
// classic schema calls the field and what it actually holds.
//
// Exactly TWO user-identity attributes ship on each transport. Do not add a
// third: #151 was `user_id` and `user_principal_name` set from ONE variable,
// unconditionally, byte-identical on every record forever. See
// TestUserIdentityAttrsAreExactlyKeyAndID.
//
// Running both at once therefore DUPLICATES every overlapping record. That is
// degraded, not broken (same id, so downstream dedupe works), and it resolves
// when m365.unified_audit is retired — which is deliberately not part of this
// change, so the two can coexist while this one is proven live.
//
// # Record selection
//
// By default every mapped record ships. A tenant can opt into a record-type
// allow-list to save downstream ingest. Unlike m365.unified_audit's server-side
// filter, it runs after fetching each blob and does not reduce API traffic.
//
// # Namespace and cardinality
//
// M365 activity is neither an Entra nor an Intune signal, so it shares the
// top-level "m365.audit" log EventName with its sibling. This collector emits
// only LOGS and no metrics.
//
// Cardinality note (INVERTED from the metric collectors): these are LOGS, so
// per-entity detail — the record id, UPN, client IP, object id, actor ids —
// belongs here as structured log attributes. That same data must NEVER become a
// metric label. See reference/telemetry-model.md for why this bounds
// cardinality rather than acting as a privacy control.
//
// # Secret redaction — the ONE genuine content exclusion
//
// These records carry ModifiedProperties with OldValue/NewValue, which for a
// credential or certificate change IS the credential. mapRecord emits the
// changed property NAMES and never their values, exactly as intune/auditevents
// does. That is the whole exclusion.
//
// ExtendedProperties[].Value IS emitted, and the earlier decision to withhold it
// was wrong. It was withheld on a SHAPE argument — the value is a JSON-encoded
// string (#100) of unbounded, workload-defined form — but "awkward to model" is
// not "unsafe to ship". Applying the secret exclusion as a general caution
// produced #110 and #111 (see reference/telemetry-model.md). What these values actually
// carry, live: additionalDetails ({"User-Agent":…,"AppId":…}),
// extendedAuditEventCategory ("ServicePrincipal"), and LoginError
// ("…;PP_E_BAD_PASSWORD;The entered and stored passwords do not match."). For a
// SIEM that is the signal, not the noise — anomalous user agents and repeated
// login errors are what you build detections on. Withholding them would be #83
// exactly: fetch a per-entity row, judge it too messy to keep, and it reaches no
// pipeline at all.
//
// The line, stated so it is not re-drawn by feel: ModifiedProperties values are
// excluded because they can BE a credential. Nothing else is excluded.
//
// PII is emphatically NOT excluded and must not be: UPN, client IP and object
// id are emitted here by design — graph2otel is a SIEM feed.
//
// # The read-only property
//
// POST /subscriptions/start is a WRITE — the second break in graph2otel's
// read-only property after the Intune reports-export job. It creates a
// subscription rather than mutating tenant data, and ActivityFeed.Read (a read
// scope) authorizes it, so the break is narrower than the export-job one. It is
// still a write. The engine owns when it happens; this package only declares
// the scope.
//
// See GitHub issue #100.
package activity

import (
	"time"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/collectors/m365/internal/auditmap"
	"github.com/rknightion/graph2otel/internal/o365activityclient"
	"github.com/rknightion/graph2otel/internal/o365pipeline"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// Schedule tuning. Unlike m365.unified_audit — whose 30-minute floor exists
// because creating queries in rapid succession returns HTTP 429 (#98) — this
// API quotes 2,000 req/min per tenant and content lists ~2 MINUTES after the
// event (live, #100), so the cadence is set by usefulness rather than by
// throttling. One tick is one list plus one fetch per NEW blob per content
// type; on the live tenant that is ~22 fetches/day.
//
// lag keeps the window's upper bound off "now": records land minutes behind the
// event, and blobs are explicitly non-sequential ("one content blob can contain
// events that occurred prior to an earlier content blob"), so querying up to now
// would repeatedly miss late arrivals. The engine's own overlap + dual
// contentId/record-Id dedupe is what actually catches them; lag just avoids
// making it do that work every tick.
const (
	interval        = 10 * time.Minute
	lag             = 5 * time.Minute
	initialLookback = 4 * time.Hour
	// maxWindow matches the API's hard 24h range cap on /subscriptions/content.
	// Over that, the API rejects with AF20055 or — worse — returns HTTP 200 with
	// SILENTLY PARTIAL results. o365activityclient chunks internally so a wider
	// window would still be correct, but keeping it at the cap keeps one tick to
	// one request per content type.
	maxWindow = 24 * time.Hour
)

// defaultContentTypes is what a default deployment subscribes to.
//
// This API has no server-side record filtering, so subscriptions determine
// how much data is fetched. Do not opt operators into a firehose by default.
//
// Deliberately excluded, each for its own reason:
//
//   - Audit.General: 95.8% endpoint-DLP noise live (3,865 of 4,035 records from
//     ONE host on a SIX-device tenant, #100) — precisely the record type #98
//     already excluded as "high volume, low signal". Opt-in. Note the cost of
//     enabling it is bandwidth and CPU, NOT quota: 22 fetches/day against a
//     2,000 req/min ceiling. Affordable but absurd.
//   - Audit.AzureActiveDirectory: duplicates entra.directory_audits and
//     entra.signins.interactive (a live blob held 8 UserLoggedIn of 20 records,
//     #100). Both are logs-only, so running them together ships dupes.
//   - DLP.All: opt-in, and the only content type whose payload is a SECRETS
//     hazard rather than merely a volume one. Its mapper is built (#370,
//     live-measured 2026-07-29 against a deliberate match: 8 records, 24
//     sensitive-information matches, 11 distinct sensitive information types
//     across OneDrive and Exchange) and drops DetectedValues whole — see
//     RequiredPermissions for what that object actually contains and why the
//     exclusion is wider than #100 assumed. Subscribing also requires the
//     tenant to grant ActivityFeed.ReadDlp, which this collector declares only
//     when DLP.All is configured.
var defaultContentTypes = []o365activityclient.ContentType{
	o365activityclient.ContentExchange,
	o365activityclient.ContentSharePoint,
}

const (
	// collectorName is the stable collector key / config key.
	collectorName = "m365.activity"
	// eventName is the OTLP LogRecord EventName every record carries. It is
	// deliberately IDENTICAL to m365.unified_audit's: the two are one signal
	// over two transports, and forking the name would make them un-joinable
	// (see the package doc).
	eventName = auditmap.EventName
	// checkpointKey namespaces this collector's cursor. It is deliberately NOT
	// interchangeable with m365.unified_audit's: that one stores a query
	// watermark over createdDateTime, this one a watermark plus seen contentIds
	// and record Ids over contentCreated. Sharing a namespace would make each
	// dedupe the other's records away. Distinct keys are also why the two can
	// coexist during migration rather than needing a checkpoint conversion.
	checkpointKey = "/activity/feed/subscriptions/content#m365"
)

// collectorImpl is the M365 activity WindowCollector: the generic
// o365pipeline.ActivityCollector plus the policy declarations that are this
// SIGNAL's rather than the transport's — which conflicts it duplicates, and
// which app role it needs. Mirrors unifiedaudit.collectorImpl over
// jobpipeline.JobCollector.
//
// The Name/DefaultInterval/Lag/CollectWindow adapter used to live here, because
// this was the engine's only collector. It now lives in o365pipeline alongside
// the engine, next to logpipeline.LogCollector and jobpipeline.JobCollector:
// the bridge from Collect(ctx, from, to, e) error to collector.WindowCollector
// is a property of the engine's shape, so every collector on it needs the same
// one. This package keeps only the tuning constants it passes in.
//
// It is deliberately NOT Experimental — see the package doc.
type collectorImpl struct {
	*o365pipeline.ActivityCollector
	// contentTypes is what this tenant actually subscribes to, kept so
	// RequiredPermissions can declare ActivityFeed.ReadDlp only when DLP.All is
	// among them — see RequiredPermissions.
	contentTypes []o365activityclient.ContentType
}

// Profiles declares this collector's profile membership.
func (*collectorImpl) Profiles() collector.ProfileSet { return collector.ProfileGraph }

// ConflictsWith declares m365.unified_audit: the two are one signal over two
// transports, emitting the same event name with the same record Id, so enabling
// both ships every M365 audit record twice into one stream (#144).
//
// The composition root refuses to start rather than warning. Downstream dedupe
// on `id` does work — which is exactly what makes the state dangerous, because
// it looks fine until someone counts. Both collectors report success on every
// tick and nothing carries provenance (#141), so the duplication is invisible
// at the source and indistinguishable from real volume at the sink.
//
// The declaration is here rather than on m365.unified_audit because this
// collector is the second transport: it was written knowing the other exists
// (see the package doc), while m365.unified_audit predates it.
//
// Which one to disable is a genuine trade, not a formality — see the collector
// reference. This one wins on transport (stable v1.0, 2,000 req/min, ~2 min to
// content); m365.unified_audit wins on volume control (server-side
// recordTypeFilters can take Teams while excluding the endpoint-DLP firehose,
// which this API's five content-type buckets cannot express) at the cost of a
// beta dependency.
func (c *collectorImpl) ConflictsWith() []string {
	return []string{"m365.unified_audit"}
}

// RequiredPermissions declares the least-privilege application role.
//
// ActivityFeed.Read alone covers the whole feed AND authorizes POST
// /subscriptions/start — the WRITE that is graph2otel's second read-only break
// after the Intune reports-export job. That the write needs no ReadWrite scope
// is what makes this break the narrower of the two; the export job genuinely
// requires a DeviceManagement*.ReadWrite.All.
//
// ActivityFeed.ReadDlp is declared ONLY when this tenant subscribes to DLP.All.
// It gates the sensitive-data detail on DLP records and is worthless — an
// unused permission on a secrets-bearing surface — for a tenant that does not
// subscribe. Declaring it conditionally keeps the preflight check honest in
// both directions: it is named when it is needed and absent when it is not.
//
// SECURITY (built, #370, live-measured 2026-07-29). The DLP payload carries the
// matched content at PolicyDetails[].Rules[].ConditionsMatched
// .SensitiveInformation[].SensitiveInformationDetections.DetectedValues[], and
// BOTH of that object's fields are unsafe: `Name` is the matched value verbatim
// (an AWS secret access key, a password, a card number) and `Value` is a
// ~100-135 character WINDOW OF THE SURROUNDING DOCUMENT — measured leaking the
// tail of the preceding access key ID and the start of the next section,
// content that was never itself a match. That makes it strictly worse than
// #100's "the value IS the credential": it exfiltrates arbitrary adjacent text
// bounded only by a character window.
//
// Same class as ModifiedProperties OldValue/NewValue (see auditmap): emit the
// classification metadata and NEVER DetectedValues. auditmap's allowlist
// excludes it by construction and reads nothing from that object except
// ResultsTruncated; a sentinel test proves the values reach no attribute, body
// or fixture by any path.
func (c *collectorImpl) RequiredPermissions() []string {
	perms := []string{"ActivityFeed.Read"}
	for _, ct := range c.contentTypes {
		if ct == o365activityclient.ContentDLPAll {
			perms = append(perms, "ActivityFeed.ReadDlp")
			break
		}
	}
	return perms
}

// newCollector builds the M365 activity collector for one tenant, wiring the
// engine to the tenant's Management Activity API client and checkpoint store.
//
// The tenant's configured ContentTypes REPLACE the default rather than extend
// it: this API has no server-side filtering, so every subscribed content type
// is fetched in full, and quietly adding the default to an explicit config would
// double an operator's bill without their asking.
//
// The cold-start lookback lives in exactly ONE place: this collector's
// RegisteredWindow.InitialLookback, which collector.nextWindow honors when it
// computes [from, to]. o365pipeline.EndpointConfig deliberately has no lookback
// field to set — it briefly did, and setting it in both places would have let
// the engine and the scheduler disagree about the same window, with the
// scheduler winning silently. On a cold start the engine now takes our `from`
// verbatim; on a warm tick it ignores it and resumes from watermark minus
// o365pipeline.DefaultOverlap. The 7-day API bound stays enforced either way:
// the client's ListContent clamps startTime and warns when it fires, so an
// over-eager lookback here is clamped rather than rejected.
func newCollector(d collectors.O365Deps) *collectorImpl {
	contentTypes := d.ContentTypes
	if len(contentTypes) == 0 {
		contentTypes = defaultContentTypes
	}
	cfg := o365pipeline.EndpointConfig{
		CollectorName: collectorName,
		ContentTypes:  contentTypes,
		CheckpointKey: checkpointKey,
		EventName:     eventName,
		IncludeRecord: recordTypeFilter(d.RecordTypeAllowList),
		Map:           mapRecord,
	}
	return &collectorImpl{
		ActivityCollector: o365pipeline.NewActivityCollector(
			collectorName, interval, lag, d.Client, d.Store, cfg),
		contentTypes: contentTypes,
	}
}

// recordTypeFilter uses the wire ID, not the display name. The existing name
// table is incomplete; an explicit numeric ID can select even an unnamed type.
func recordTypeFilter(ids []int64) func(map[string]any) bool {
	if len(ids) == 0 {
		return nil
	}
	allowed := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		allowed[id] = struct{}{}
	}
	return func(rec map[string]any) bool {
		id, ok := auditmap.WholeNum(rec, "RecordType")
		if !ok {
			return false
		}
		_, match := allowed[id]
		return match
	}
}

func init() {
	collectors.RegisterO365(func(d collectors.O365Deps) collectors.RegisteredWindow {
		return collectors.RegisteredWindow{
			Collector:       newCollector(d),
			InitialLookback: initialLookback,
			MaxWindow:       maxWindow,
		}
	})
}

// Compile-time checks that the collector satisfies every interface the
// composition root type-asserts on. Failing the WindowCollector one would make
// it silently never run.
var (
	_ collector.WindowCollector = (*collectorImpl)(nil)
	_ collectors.ConflictsWith  = (*collectorImpl)(nil)
)

// mapRecord turns one raw Management Activity API record into its dedupe id
// (the record's immutable Id) and the OTLP log Event.
//
// ok=false DROPS the record, and there is exactly ONE reason for it: no
// parseable CreationTime. There is deliberately no "now" fallback — a zero
// Timestamp means "now" to telemetry.Event, so falling back would stamp a stale
// record with the poll time and silently misplace it in time, which is the #135
// bug exactly. A wrong timestamp surfaces as nothing at all; a dropped record
// surfaces as a drop.
//
// A record with no Id is NOT dropped, and that is deliberate: it is emitted with
// an empty dedupe id, per #112 (data reaching no pipeline is a bug) and per the
// engine's stated contract, which honors an empty id. Such a record cannot be
// deduped, but every record on this API carries an Id — it is mandatory in the
// Common Schema — so this is a should-never-happen path, and shipping an
// undedupeable record beats silently discarding one.
//
// Classic auditData fields (Workload, ResultStatus, ClientIP, OrganizationId,
// Version, AzureActiveDirectoryEventType, ModifiedProperties,
// ExtendedProperties, Actor, quarantine fields, DLP metadata, and Teams
// fields) are delegated to auditmap.MapClassicAttrs so m365.activity and
// m365.unified_audit emit identical attributes for the same classic record.
func mapRecord(rec map[string]any) (string, telemetry.Event, bool) {
	ts, ok := auditmap.ParseWireTime(collectors.Str(rec, "CreationTime"))
	if !ok {
		return "", telemetry.Event{}, false
	}
	id := collectors.Str(rec, "Id")
	operation := collectors.Str(rec, "Operation")
	// `service` is ABSENT on this API. The query API emits it, and on the live
	// #98 record it was byte-identical to auditData.Workload — so Workload
	// feeds both attributes, keeping `service` present on both transports
	// rather than leaving a hole on one.
	workload := collectors.Str(rec, "Workload")
	// UserId on the classic schema IS the query API's userPrincipalName —
	// live-verified byte-identical on 500/500 records over the same tenant and
	// window (2026-07-17, #100), sentinels and all. So it feeds `user_id` on
	// both transports unconditionally.
	userID := collectors.Str(rec, "UserId")
	result := collectors.Str(rec, "ResultStatus")

	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrId, id)
	telemetry.SetStr(attrs, semconv.AttrOperation, operation)
	telemetry.SetStr(attrs, semconv.AttrService, workload)
	telemetry.SetStr(attrs, semconv.AttrUserId, userID)
	telemetry.SetStr(attrs, semconv.AttrUserKey, collectors.Str(rec, "UserKey"))
	telemetry.SetStr(attrs, semconv.AttrObjectId, collectors.Str(rec, "ObjectId"))

	// RecordType / UserType are INTs here and STRINGs on the query API. Emit
	// the int unconditionally (it is the only lossless form, and Microsoft's
	// published table does not cover every value this tenant emits) and the
	// converged name only when it resolves — never a guess.
	if n, present := auditmap.Num(rec, "RecordType"); present {
		attrs[semconv.AttrRecordTypeId] = auditmap.Itoa(n)
		if name, known := auditmap.RecordTypeName(n); known {
			attrs[semconv.AttrRecordType] = name
		}
	}
	if n, present := auditmap.Num(rec, "UserType"); present {
		attrs[semconv.AttrUserTypeId] = auditmap.Itoa(n)
		if name, known := auditmap.UserTypeName(n); known {
			attrs[semconv.AttrUserType] = name
		}
	}

	auditmap.MapClassicAttrs(attrs, rec)

	return id, telemetry.Event{
		Name:      eventName,
		Body:      auditmap.Body(operation, workload, userID),
		Severity:  auditmap.Severity(result),
		Timestamp: ts,
		Attrs:     attrs,
	}, true
}
