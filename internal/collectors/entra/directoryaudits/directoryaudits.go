// Package directoryaudits is the Entra directory audit log source: a single
// WindowCollector over GET /auditLogs/directoryAudits, emitting one OTLP log
// record per audit event through the generic logpipeline engine (#13).
//
// The directory audit log is the tenant's config-change trail: role
// assignments, policy changes, application creation, password resets (SSPR
// events land here too, under the user-management categories, since there is
// no dedicated SSPR event API). Unlike sign-ins it is readable on Entra ID
// Free (shorter retention only), so this collector declares no license gate.
//
// Cardinality note (INVERTED from the metric collectors): these are LOGS, so
// per-entity detail — the record id, correlationId, initiator/target
// identifiers — belongs here as structured log attributes. That same data
// must NEVER become a metric label; this package emits no metrics.
//
// See GitHub issue #22.
package directoryaudits

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/logpipeline"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	// path is the Graph v1.0 path this collector polls.
	path = "/auditLogs/directoryAudits"
	// name is the stable collector key.
	name = "entra.directory_audits"
	// eventName is the OTLP LogRecord EventName every directory audit record
	// carries.
	eventName = "entra.directory_audit"
)

// Schedule tuning: directory audits poll cheaply and trail "now" by a safety
// margin so a still-landing record is not missed.
const (
	interval        = 5 * time.Minute
	lag             = 15 * time.Minute
	initialLookback = time.Hour
	maxWindow       = 24 * time.Hour
)

// collectorImpl is the directory-audits WindowCollector: the generic
// LogCollector plus the permission declaration the composition root's
// preflight check reads. No license gate — directory audits are available on
// Entra ID Free (shorter retention only), and this is not a beta endpoint.
type collectorImpl struct {
	*logpipeline.LogCollector
}

// Profiles declares this collector's profile membership.
func (*collectorImpl) Profiles() collector.ProfileSet { return collector.ProfileGraph }

// RequiredPermissions declares the least-privilege Graph application scope.
func (c *collectorImpl) RequiredPermissions() []string { return []string{"AuditLog.Read.All"} }

// OverlapConfigurable reports that the Graph directory-audits stream honours a
// configured steady-state overlap override (#907).
func (*collectorImpl) OverlapConfigurable() bool { return true }

// newCollector builds the directory-audits WindowCollector.
func newCollector(d collectors.WindowDeps) *collectorImpl {
	cfg := logpipeline.EndpointConfig{
		Path:            path,
		TimeField:       "activityDateTime",
		Flavor:          logpipeline.FlavorGeLe,
		OrderByReliable: true, // $orderby activityDateTime asc is reliable on directoryAudits
		Overlap:         d.OverlapFor(name),
		Map:             mapDirectoryAudit,
	}
	lc := logpipeline.NewLogCollector(name, interval, lag, d.TenantID, cfg, d.Fetcher, d.Store)
	return &collectorImpl{LogCollector: lc}
}

// mapDirectoryAudit turns one raw directoryAudit record into its dedupe id
// (the immutable record id) and the OTLP log Event. It sets only the
// attributes actually present: an audit initiated by an application (rather
// than a user) has no initiatedBy.user, and a record with no targetResources
// entries carries none of the target attributes.
func mapDirectoryAudit(rec map[string]any) (string, telemetry.Event) {
	id := collectors.Str(rec, "id")
	category := collectors.Str(rec, "category")
	activityDisplayName := collectors.Str(rec, "activityDisplayName")
	result := collectors.Str(rec, "result")

	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrId, id)
	telemetry.SetStr(attrs, semconv.AttrCategory, category)
	telemetry.SetStr(attrs, semconv.AttrActivityDisplayName, activityDisplayName)
	telemetry.SetStr(attrs, semconv.AttrResult, result)
	telemetry.SetStr(attrs, semconv.AttrResultReason, collectors.Str(rec, "resultReason"))
	telemetry.SetStr(attrs, semconv.AttrLoggedByService, collectors.Str(rec, "loggedByService"))
	telemetry.SetStr(attrs, semconv.AttrCorrelationId, collectors.Str(rec, "correlationId"))

	if initiatedBy := collectors.Nested(rec, "initiatedBy"); initiatedBy != nil {
		if user := collectors.Nested(initiatedBy, "user"); user != nil {
			telemetry.SetStr(attrs, semconv.AttrInitiatorUserPrincipalName, collectors.Str(user, "userPrincipalName"))
			telemetry.SetStr(attrs, semconv.AttrInitiatorUserId, collectors.Str(user, "id"))
		}
		if app := collectors.Nested(initiatedBy, "app"); app != nil {
			telemetry.SetStr(attrs, semconv.AttrInitiatorAppDisplayName, collectors.Str(app, "displayName"))
			telemetry.SetStr(attrs, semconv.AttrInitiatorAppId, collectors.Str(app, "appId"))
			// appId is null on every app-initiated record this project has
			// captured live; servicePrincipalId is the only identifier left
			// on those records, so it is mapped as its own distinct
			// attribute rather than folded into initiator_app_id (#168).
			telemetry.SetStr(attrs, semconv.AttrInitiatorServicePrincipalId, collectors.Str(app, "servicePrincipalId"))
		}
	}

	if targets, ok := rec["targetResources"].([]any); ok {
		attrs[semconv.AttrTargetResourceCount] = len(targets)
		var displayNames []string
		var modNames []string
		seenMod := map[string]bool{}
		for _, tr := range targets {
			t, ok := tr.(map[string]any)
			if !ok {
				continue
			}
			if dn := collectors.Str(t, "displayName"); dn != "" {
				displayNames = append(displayNames, dn)
			}
			// modifiedProperties[] carries the actually-actionable detail of a
			// config change — WHICH role was assigned, WHICH scope was consented
			// (#190). They are spread across the event's targetResources (most
			// entries carry none), so walk them all and collect the union.
			mods, ok := t["modifiedProperties"].([]any)
			if !ok {
				continue
			}
			for _, mp := range mods {
				m, ok := mp.(map[string]any)
				if !ok {
					continue
				}
				dn := collectors.Str(m, "displayName")
				if dn == "" {
					continue
				}
				if !seenMod[dn] {
					seenMod[dn] = true
					modNames = append(modNames, dn)
				}
				// Emit the NAMES of every changed property always; emit a VALUE
				// only for the two safe, bounded, actionable fields. This is
				// deliberately NOT a general newValue dump: a `Credential`
				// newValue can BE the credential. See the secret exclusion in
				// reference/telemetry-model.md and #190.
				switch dn {
				case "Role.DisplayName":
					if _, set := attrs[semconv.AttrRoleName]; !set {
						telemetry.SetStr(attrs, semconv.AttrRoleName, unquoteAuditValue(collectors.Str(m, "newValue")))
					}
				case "AppRole.Value":
					if _, set := attrs[semconv.AttrGrantedScope]; !set {
						telemetry.SetStr(attrs, semconv.AttrGrantedScope, unquoteAuditValue(collectors.Str(m, "newValue")))
					}
				}
			}
		}
		if len(displayNames) > 0 {
			attrs[semconv.AttrTargetDisplayNames] = displayNames
		}
		if len(modNames) > 0 {
			sort.Strings(modNames)
			attrs[semconv.AttrModifiedPropertyNames] = modNames
		}
	}

	sev := telemetry.SeverityInfo
	if result == "failure" {
		sev = telemetry.SeverityWarn
	}

	return id, telemetry.Event{
		Name:     eventName,
		Body:     fmt.Sprintf("%s: %s (%s)", category, activityDisplayName, result),
		Severity: sev,
		Attrs:    attrs,
	}
}

// --- small defensive accessors for untyped Graph JSON ---

// unquoteAuditValue strips the extra JSON-string layer Graph wraps a
// modifiedProperty newValue in: the wire `"newValue":"\"Purview Workload
// Content Writer\""` arrives here (after the engine's top-level JSON decode) as
// the Go string `"Purview Workload Content Writer"` — quotes included — and this
// unwraps it to `Purview Workload Content Writer`. A newValue that is not a JSON
// string (e.g. `[true]`, or an already-bare value) is returned unchanged, so it
// is safe to call on any property. [live-measured 2026-07-19, #190]
func unquoteAuditValue(s string) string {
	var out string
	if json.Unmarshal([]byte(s), &out) == nil {
		return out
	}
	return s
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

// Compile-time checks that the directory-audits collector satisfies every
// interface the composition root type-asserts on.
var (
	_ collector.WindowCollector      = (*collectorImpl)(nil)
	_ collectors.OverlapConfigurable = (*collectorImpl)(nil)
)
