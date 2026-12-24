// Package signins is the Entra sign-in log source: four WindowCollectors over
// GET /auditLogs/signIns, one per signInEventTypes slice, each emitting one
// OTLP log record per sign-in through the generic logpipeline engine (#13).
//
// Four separate collectors are required because Microsoft Graph cannot combine
// user and servicePrincipal/managedIdentity event types in a single
// signInEventTypes $filter, and each stream wants its own watermark + volume
// isolation (non-interactive user sign-ins alone are, for most tenants, the
// bulk of all sign-in traffic). They share the sign-in record mapping (this
// file's mapSignIn) but register independently.
//
// v1.0 vs beta (verified live 2026-07-15): the DEFAULT /auditLogs/signIns
// collection on v1.0 returns interactive user sign-ins, so the interactive
// collector runs on v1.0 and is enabled by default. The three
// signInEventTypes-filtered streams are BETA-ONLY — v1.0 returns HTTP 400
// "Could not find a property named 'signInEventTypes' on type
// 'microsoft.graph.signIn'" — so they target the beta endpoint via
// EndpointConfig.BaseURLOverride and are marked Experimental (opt-in): a
// default deployment gets interactive sign-ins on the stable API, and an
// operator explicitly opts into the beta streams for the full picture.
//
// Cardinality note (INVERTED from the metric collectors): these are LOGS, so
// per-entity detail — userPrincipalName, ipAddress, correlationId, the sign-in
// id — belongs here as structured log attributes. That same data must NEVER
// become a metric label; this package emits no metrics, only logs.
//
// See GitHub issues #18 (interactive), #19 (non-interactive user), #20
// (service principal), #21 (managed identity).
package signins

import (
	"fmt"
	"time"

	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/logpipeline"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	// signInsPath is the shared Graph path for all four streams.
	signInsPath = "/auditLogs/signIns"
	// betaBaseURL is the Graph beta service root the signInEventTypes-filtered
	// streams require (the filter is beta-only; v1.0 400s on it).
	betaBaseURL = "https://graph.microsoft.com/beta"
	// eventName is the OTLP LogRecord EventName every sign-in record carries.
	eventName = "entra.signin"
)

// Schedule tuning shared by all four sign-in streams. Sign-in logs need P1
// regardless of slice, poll cheaply, and trail "now" by a safety margin so a
// still-landing record is not missed.
const (
	interval        = 5 * time.Minute
	lag             = 15 * time.Minute
	initialLookback = time.Hour
	maxWindow       = 24 * time.Hour
)

// spec describes one sign-in stream: its stable collector name, the beta
// signInEventTypes predicate (empty = the v1.0 default interactive slice), and
// whether it is a beta/opt-in stream.
type spec struct {
	name       string // stable collector key, e.g. "entra.signins.non_interactive"
	eventType  string // signInEventTypes value, e.g. "nonInteractiveUser"; "" = default interactive
	beta       bool   // beta endpoint + Experimental opt-in
	checkpoint string // checkpoint namespace suffix (streams share signInsPath)
	// selfExcludable marks the stream whose records the tenant's exclude_self flag
	// filters (#176): only the service-principal stream, because the poller's own
	// token acquisitions ARE service-principal sign-ins (its appId appears here).
	// User/managed-identity sign-ins are never the poller, so they are not
	// self-excludable and ignore the flag.
	selfExcludable bool
}

// specs is the fixed set of four sign-in streams.
var specs = []spec{
	{name: "entra.signins.interactive", eventType: "", beta: false, checkpoint: "interactive"},
	{name: "entra.signins.non_interactive", eventType: "nonInteractiveUser", beta: true, checkpoint: "nonInteractiveUser"},
	{name: "entra.signins.service_principal", eventType: "servicePrincipal", beta: true, checkpoint: "servicePrincipal", selfExcludable: true},
	{name: "entra.signins.managed_identity", eventType: "managedIdentity", beta: true, checkpoint: "managedIdentity"},
}

// slice is the sign-in event type this stream represents, used to stamp
// sign_in_event_types when the wire omits it (#418). It is DERIVED from
// eventType rather than restated, so the stamped value cannot drift from the
// filter the stream actually sends. The one stream with no filter is the v1.0
// default collection, which is the interactive slice by definition — that is
// exactly what `eventType: ""` means in specs below.
func (s spec) slice() string {
	if s.eventType != "" {
		return s.eventType
	}
	return "interactiveUser"
}

// collectorImpl is one sign-in WindowCollector: the generic LogCollector plus
// the license and beta-opt-in declarations the composition root gates on.
type collectorImpl struct {
	*logpipeline.LogCollector
	beta bool
}

// Profiles declares this collector's profile membership.
func (*collectorImpl) Profiles() collector.ProfileSet { return collector.ProfileGraph }

// RequiredCapability declares that every sign-in stream needs Entra ID P1 (the
// sign-in logs are unavailable on Free); the composition root skips the
// collector on an insufficient tier. Implements license.CapabilityRequirer.
func (c *collectorImpl) RequiredCapability() license.Capability { return license.CapEntraP1 }

// RequiredPermissions declares the hard Graph scope. Policy.Read.All is a SOFT
// dependency (without it the appliedConditionalAccessPolicies sub-object is
// silently omitted, not an error), so it is not listed as required here.
func (c *collectorImpl) RequiredPermissions() []string { return []string{"AuditLog.Read.All"} }

// Experimental marks the three signInEventTypes-filtered (beta) streams as
// opt-in; the interactive (v1.0) stream returns false and stays default-on.
func (c *collectorImpl) Experimental() bool { return c.beta }

// OverlapConfigurable reports that the four Graph sign-in streams honour a
// configured steady-state overlap override (#907).
func (*collectorImpl) OverlapConfigurable() bool { return true }

// newCollector builds one sign-in stream's WindowCollector from its spec.
func newCollector(s spec, d collectors.WindowDeps) *collectorImpl {
	cfg := logpipeline.EndpointConfig{
		Path:            signInsPath,
		CheckpointKey:   signInsPath + "#" + s.checkpoint,
		TimeField:       "createdDateTime",
		Flavor:          logpipeline.FlavorGeLe,
		OrderByReliable: true, // $orderby createdDateTime asc is reliable on signIns
		Overlap:         d.OverlapFor(s.name),
		Map:             mapSignInFor(s.slice()),
	}
	if s.eventType != "" {
		cfg.BaseURLOverride = betaBaseURL
		cfg.FilterExtra = fmt.Sprintf("signInEventTypes/any(t: t eq '%s')", s.eventType)
	}
	if s.selfExcludable {
		// The poller's own service-principal sign-ins carry its appId here (#176).
		// Wire the tenant's exclude_self flag through; the filter no-ops unless the
		// flag is on AND the authenticated application ID was proved (both come
		// from WindowDeps).
		cfg.ExcludeSelf = d.ExcludeSelf
		cfg.SelfClientID = d.SelfClientID
		cfg.SelfAppID = func(rec map[string]any) string { return collectors.Str(rec, "appId") }
		cfg.CollectorName = s.name
	}
	lc := logpipeline.NewLogCollector(s.name, interval, lag, d.TenantID, cfg, d.Fetcher, d.Store)
	return &collectorImpl{LogCollector: lc, beta: s.beta}
}

// mapSignInFor binds a stream's own sign-in event type to the shared mapper.
// The v1.0 default collection carries no `signInEventTypes` property at all
// (pinned by TestLiveInteractiveRecordCarriesNoSignInEventTypes; $select-ing it
// on v1.0 returns 400 while beta returns 200), so without this the interactive
// stream would be the one stream of four whose records lack the attribute —
// silently unmatched by any query that identifies a slice by event type (#418).
// The stream knows which slice it polls, so it supplies what the wire omits.
// streamEventType is "" for a stream that has no single slice, which leaves the
// old wire-only behavior untouched.
func mapSignInFor(streamEventType string) func(map[string]any) (string, telemetry.Event) {
	return func(rec map[string]any) (string, telemetry.Event) {
		return mapSignIn(rec, streamEventType)
	}
}

// mapSignIn turns one raw signIn record into its dedupe id (the immutable
// sign-in id) and the OTLP log Event. It sets only the attributes actually
// present, so a service-principal or managed-identity sign-in (no
// userPrincipalName) simply omits that attribute rather than emitting an empty
// one. The same signIn resource shape serves all four streams; streamEventType
// is the caller's slice, applied only where the wire omits signInEventTypes.
func mapSignIn(rec map[string]any, streamEventType string) (string, telemetry.Event) {
	id := collectors.Str(rec, "id")

	attrs := telemetry.Attrs{}
	telemetry.SetStr(attrs, semconv.AttrId, id)
	telemetry.SetStr(attrs, semconv.AttrCorrelationId, collectors.Str(rec, "correlationId"))
	telemetry.SetStr(attrs, semconv.AttrUserPrincipalName, collectors.Str(rec, "userPrincipalName"))
	telemetry.SetStr(attrs, semconv.AttrUserId, collectors.Str(rec, "userId"))
	telemetry.SetStr(attrs, semconv.AttrAppId, collectors.Str(rec, "appId"))
	telemetry.SetStr(attrs, semconv.AttrAppDisplayName, collectors.Str(rec, "appDisplayName"))
	telemetry.SetStr(attrs, semconv.AttrResourceDisplayName, collectors.Str(rec, "resourceDisplayName"))
	telemetry.SetStr(attrs, semconv.AttrResourceId, collectors.Str(rec, "resourceId"))
	telemetry.SetStr(attrs, semconv.AttrServicePrincipalId, collectors.Str(rec, "servicePrincipalId"))
	telemetry.SetStr(attrs, semconv.AttrServicePrincipalName, collectors.Str(rec, "servicePrincipalName"))
	telemetry.SetStr(attrs, semconv.AttrIpAddress, collectors.Str(rec, "ipAddress"))
	telemetry.SetStr(attrs, semconv.AttrClientAppUsed, collectors.Str(rec, "clientAppUsed"))
	telemetry.SetStr(attrs, semconv.AttrConditionalAccessStatus, collectors.Str(rec, "conditionalAccessStatus"))
	telemetry.SetStr(attrs, semconv.AttrRiskLevelDuringSignIn, collectors.Str(rec, "riskLevelDuringSignIn"))
	telemetry.SetStr(attrs, semconv.AttrRiskState, collectors.Str(rec, "riskState"))

	if loc := collectors.Nested(rec, "location"); loc != nil {
		telemetry.SetStr(attrs, semconv.AttrLocationCountryOrRegion, collectors.Str(loc, "countryOrRegion"))
	}
	// The wire always wins, so a future v1.0 that starts returning the property
	// is picked up with no code change, and a mislabelled stream can never
	// overwrite what Graph actually said.
	if types := strSlice(rec, "signInEventTypes"); len(types) > 0 {
		attrs[semconv.AttrSignInEventTypes] = types
	} else if streamEventType != "" {
		attrs[semconv.AttrSignInEventTypes] = []string{streamEventType}
	}

	// status is a nested object with a numeric errorCode; 0 means success.
	errorCode := 0
	sev := telemetry.SeverityInfo
	if st := collectors.Nested(rec, "status"); st != nil {
		if f, ok := st["errorCode"].(float64); ok {
			errorCode = int(f)
			attrs[semconv.AttrStatusErrorCode] = errorCode
		}
		telemetry.SetStr(attrs, semconv.AttrStatusFailureReason, collectors.Str(st, "failureReason"))
		if errorCode != 0 {
			sev = telemetry.SeverityWarn
		}
	}

	return id, telemetry.Event{
		Name:     eventName,
		Body:     signInBody(rec, errorCode),
		Severity: sev,
		Attrs:    attrs,
	}
}

// signInBody builds a short human-readable summary line for a sign-in record.
func signInBody(rec map[string]any, errorCode int) string {
	who := collectors.Str(rec, "userPrincipalName")
	if who == "" {
		who = collectors.Str(rec, "servicePrincipalName")
	}
	if who == "" {
		who = "unknown principal"
	}
	app := collectors.Str(rec, "appDisplayName")
	if app == "" {
		app = collectors.Str(rec, "resourceDisplayName")
	}
	result := "success"
	if errorCode != 0 {
		result = fmt.Sprintf("failure (%d)", errorCode)
	}
	return fmt.Sprintf("sign-in by %s to %s: %s", who, app, result)
}

// --- small defensive accessors for untyped Graph JSON ---

func strSlice(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func init() {
	for _, s := range specs {
		collectors.RegisterWindow(func(d collectors.WindowDeps) collectors.RegisteredWindow {
			return collectors.RegisteredWindow{
				Collector:       newCollector(s, d),
				InitialLookback: initialLookback,
				MaxWindow:       maxWindow,
			}
		})
	}
}

// Compile-time checks that the sign-in collector satisfies every interface the
// composition root type-asserts on.
var (
	_ collector.WindowCollector      = (*collectorImpl)(nil)
	_ license.CapabilityRequirer     = (*collectorImpl)(nil)
	_ collectors.Experimental        = (*collectorImpl)(nil)
	_ collectors.OverlapConfigurable = (*collectorImpl)(nil)
)
