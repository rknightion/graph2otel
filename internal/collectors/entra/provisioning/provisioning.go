// Package provisioning is the Entra provisioning log source: a single
// WindowCollector over GET /auditLogs/provisioning, emitting one OTLP log
// record per provisioningObjectSummary event through the generic
// logpipeline engine (#13).
//
// Provisioning logs capture SCIM/app-provisioning sync events — a user
// created, updated, or disabled in a target enterprise app. Its one
// structural difference from the other audit streams: the
// provisioningObjectSummary resource's activityDateTime filters with STRICT
// gt/lt (not ge/le) and its $orderby is unreliable, so this collector sets
// logpipeline.FlavorGtLt and OrderByReliable=false — the engine drains the
// full window and sorts client-side by activityDateTime rather than trusting
// server order. Correctness rests on the watermark + id-dedupe, not server
// order.
//
// Cardinality note (INVERTED from the metric collectors): these are LOGS, so
// per-entity detail — the record id, source/target identity ids, the
// provisioning job id — belongs here as structured log attributes. That same
// data must NEVER become a metric label; this package emits no metrics.
//
// See GitHub issue #23.
package provisioning

import (
	"fmt"
	"time"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/logpipeline"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	// path is the Graph v1.0 path this collector polls.
	path = "/auditLogs/provisioning"
	// name is the stable collector key.
	name = "entra.provisioning"
	// eventName is the OTLP LogRecord EventName every provisioning record
	// carries.
	eventName = "entra.provisioning"
)

// Schedule tuning: provisioning volume is proportional to the number of
// provisioning-enabled enterprise apps and their user scope (#23), so a
// longer poll interval than the 5-minute sign-in/audit streams is fine.
const (
	interval        = 15 * time.Minute
	lag             = 15 * time.Minute
	initialLookback = time.Hour
	maxWindow       = 24 * time.Hour
)

// collectorImpl is the provisioning WindowCollector: the generic
// LogCollector plus the permission declaration the composition root's
// preflight check reads. No license gate and not a beta endpoint.
type collectorImpl struct {
	*logpipeline.LogCollector
}

// Profiles declares this collector's profile membership.
func (*collectorImpl) Profiles() collector.ProfileSet { return collector.ProfileGraph }

// RequiredPermissions declares the least-privilege Graph application scope.
func (c *collectorImpl) RequiredPermissions() []string { return []string{"AuditLog.Read.All"} }

// newCollector builds the provisioning WindowCollector.
func newCollector(d collectors.WindowDeps) *collectorImpl {
	cfg := logpipeline.EndpointConfig{
		Path:            path,
		TimeField:       "activityDateTime",
		Flavor:          logpipeline.FlavorGtLt, // strict gt/lt: provisioning requires it (#23)
		OrderByReliable: false,                  // $orderby is unreliable on provisioning; sort client-side
		Map:             mapProvisioning,
	}
	lc := logpipeline.NewLogCollector(name, interval, lag, d.TenantID, cfg, d.Fetcher, d.Store)
	return &collectorImpl{LogCollector: lc}
}

// mapProvisioning turns one raw provisioningObjectSummary record into its
// dedupe id (the immutable activity id) and the OTLP log Event. It sets only
// the attributes actually present: a record with no servicePrincipal entry,
// or no errorInformation on a successful event, simply omits those
// attributes rather than emitting them empty.
func mapProvisioning(rec map[string]any) (string, telemetry.Event) {
	id := collectors.Str(rec, "id")
	action := collectors.Str(rec, "provisioningAction")

	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrId, id)
	telemetry.SetStr(attrs, semconv.AttrJobId, collectors.Str(rec, "jobId"))
	telemetry.SetStr(attrs, semconv.AttrCycleId, collectors.Str(rec, "cycleId"))
	telemetry.SetStr(attrs, semconv.AttrChangeId, collectors.Str(rec, "changeId"))
	telemetry.SetStr(attrs, semconv.AttrProvisioningAction, action)

	status := ""
	sev := telemetry.SeverityInfo
	if statusInfo := collectors.Nested(rec, "provisioningStatusInfo"); statusInfo != nil {
		status = collectors.Str(statusInfo, "status")
		telemetry.SetStr(attrs, semconv.AttrStatus, status)
		if status == "failure" {
			sev = telemetry.SeverityWarn
		}
		if errInfo := collectors.Nested(statusInfo, "errorInformation"); errInfo != nil {
			telemetry.SetStr(attrs, semconv.AttrStatusInfo, collectors.Str(errInfo, "reason"))
			telemetry.SetStr(attrs, semconv.AttrStatusErrorCode, collectors.Str(errInfo, "errorCode"))
		}
	}

	if src := collectors.Nested(rec, "sourceIdentity"); src != nil {
		telemetry.SetStr(attrs, semconv.AttrSourceIdentityId, collectors.Str(src, "id"))
		telemetry.SetStr(attrs, semconv.AttrSourceIdentityDisplayName, collectors.Str(src, "displayName"))
	}
	if tgt := collectors.Nested(rec, "targetIdentity"); tgt != nil {
		telemetry.SetStr(attrs, semconv.AttrTargetIdentityId, collectors.Str(tgt, "id"))
		telemetry.SetStr(attrs, semconv.AttrTargetIdentityDisplayName, collectors.Str(tgt, "displayName"))
	}
	// servicePrincipal is a SINGLE OBJECT on provisioningObjectSummary
	// `[live-measured 2026-07-17, #165, #167]`, not the collection the Graph
	// resource doc describes, and its name field is "displayName", not "name".
	// The old firstNested/"name" reading matched the doc but never the wire,
	// so service_principal_id/service_principal_name were silently dropped
	// from every real record.
	if sp := collectors.Nested(rec, "servicePrincipal"); sp != nil {
		telemetry.SetStr(attrs, semconv.AttrServicePrincipalId, collectors.Str(sp, "id"))
		telemetry.SetStr(attrs, semconv.AttrServicePrincipalName, collectors.Str(sp, "displayName"))
	}

	return id, telemetry.Event{
		Name:     eventName,
		Body:     fmt.Sprintf("provisioning %s: %s", action, status),
		Severity: sev,
		Attrs:    attrs,
	}
}

func init() {
	collectors.RegisterWindow(func(d collectors.WindowDeps) collectors.RegisteredWindow {
		return collectors.RegisteredWindow{
			Collector:       newCollector(d),
			InitialLookback: initialLookback,
			MaxWindow:       maxWindow,
		}
	})
}

// Compile-time checks that the provisioning collector satisfies every
// interface the composition root type-asserts on.
var (
	_ collector.WindowCollector = (*collectorImpl)(nil)
)
