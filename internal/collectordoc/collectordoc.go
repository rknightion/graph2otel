// Package collectordoc generates docs/collectors.md's reference tables from the
// live collector registry, so a collector cannot ship undocumented (#139).
//
// # Why this exists
//
// The reference was hand-maintained and drifted one-directionally: 57 collectors
// were registered and 49 documented, because adding a collector never forced a
// doc edit. Nothing in `just check` noticed. Worse, hand-diffing the table
// against the code gives the wrong answer in BOTH directions — a grep catches
// metric names as if they were collectors and misses collectors whose names come
// from spec structs. Only walking the registry gives truth.
//
// # The split: registry facts are generated, prose is hand-written, neither is
// written twice
//
// Each row is a MERGE of three sources, and every fact has exactly one home:
//
//   - Facts the registry knows — name, kind, poll interval, safety lag,
//     Experimental, the license.CapabilityRequirer capability, the declared Graph
//     permissions, and (for blob collectors) the container and effective cursor
//     key — are read off the CONSTRUCTED collector here. They are never written
//     by hand, so they cannot be wrong.
//   - Facts the registry does not know — what the collector is FOR, which Graph
//     endpoints it polls, and nuance around partial license behavior — are
//     hand-written prose in annotations.go, keyed by collector name. The bounded
//     partial requirement itself comes from availability.PartialRequirements.
//   - The metric and log-event names a collector emits are GENERATED from its
//     package's testdata/signals.json golden (#140, internal/signalcapture) —
//     see signals.go. They used to be hand-written prose here, and that prose
//     drifted uncaught: annotations.go once said entra.organization emitted
//     `entra.organization.directory.sync.last_sync_age_seconds`, a name the
//     collector never had. A golden produced FROM the real emissions cannot
//     describe a signal that does not exist.
//
// See the doc gate in cmd/graph2otel/collectordoc_test.go, which fails when a
// registered collector has no annotation, and Rows below, which fails when a
// registered collector's package has no signals.json golden.
//
// The rendered tables live between markers in docs/collectors.md; everything
// outside them (the intro, the per-section notes, the cardinality rule) is
// hand-written and Splice never touches it.
package collectordoc

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/preflight"
	"github.com/rknightion/graph2otel/internal/signalcapture"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// Markers delimit the generated block inside docs/collectors.md. Splice
// rewrites what is between them and nothing else.
const (
	beginMarker = "<!-- BEGIN GENERATED COLLECTOR REFERENCE (scripts/regen-generated.sh collectordoc) -->"
	endMarker   = "<!-- END GENERATED COLLECTOR REFERENCE -->"
)

// Kind is a collector's registration path, which is also what decides its
// column set: the three paths know different things about themselves.
type Kind int

const (
	// KindSnapshot is collectors.Register / collectors.All — metric-shaped
	// inventory polls against Graph.
	KindSnapshot Kind = iota
	// KindWindow is collectors.RegisterWindow / collectors.WindowAll —
	// log-shaped event-stream polls against Graph, with a watermark and a lag.
	KindWindow
	// KindBlob is collectors.RegisterBlob / collectors.BlobAll — read-only Azure
	// Storage ingest. These poll no Graph endpoint and declare no Graph scope, so
	// they get their own columns rather than blanks in Graph-shaped ones.
	KindBlob
)

// Annotation is the hand-written half of a row: everything about a collector
// that the registry cannot know. Every registered collector needs one, and an
// annotation with no registered collector is equally an error — see DiffNames.
type Annotation struct {
	// Collects is the one-line "what is this for", in the doc's voice.
	Collects string
	// Source is the Graph endpoint(s) polled, backticked. Blob collectors leave
	// it empty: their container comes from the registry, and Category names the
	// diagnostic-settings category it is derived from.
	Source string
	// Category is the Azure Monitor diagnostic-settings category feeding a blob
	// collector's container (e.g. "MicrosoftGraphActivityLogs"). Its casing is
	// not recoverable from the container name, which is lowercased. Blob only.
	Category string
	// Gating carries license/beta nuance the bounded registry and availability
	// metadata cannot express. Rendered alongside generated gating facts, never
	// instead of them.
	Gating string
}

// Row is one collector's fully resolved reference entry: registry facts plus
// its Annotation.
type Row struct {
	Name               string
	Profiles           collector.ProfileSet
	HighVolumeDefaults collector.ProfileSet
	Domain             string
	Kind               Kind
	Interval           time.Duration
	Lag                time.Duration // window collectors only
	Experimental       bool
	// HighVolume is the registry-declared firehose opt-in. Like Experimental it
	// is generated from the constructed collector, never a list of names in docs.
	HighVolume bool
	// AppOnlyUnsupported is the registry-declared opt-in for an endpoint that
	// Microsoft does not support with application permissions.
	AppOnlyUnsupported bool
	// Transport is this registration candidate's intrinsic source transport. The
	// current resolved transport is emitted by the availability snapshot after
	// per-tenant source and capability selection.
	Transport        telemetry.Transport
	Capability       license.Capability
	Permissions      []string
	Container        string // diagnostic collectors only
	CursorKey        string // effective blob cursor key
	EventHubCategory string // case-insensitive category key from the diagnostic collector
	Ann              Annotation
	// Signals is what the collector's package actually emits, per its
	// testdata/signals.json golden (#140). Populated by Rows, never by RowFor:
	// RowFor is tested with bare Row{} literals that carry no golden on disk,
	// so resolving it there would force every white-box test to fake one.
	Signals signalcapture.Signals
}

// domains maps a collector name's first dotted segment to its doc domain. A
// name outside this set is an error rather than a default, so a new top-level
// namespace forces a deliberate decision about where it belongs.
var domains = map[string]string{
	"entra":      "Entra ID",
	"intune":     "Intune",
	"m365":       "M365",
	"teams":      "Teams",
	"purview":    "Purview",
	"defender":   "Defender",
	"mdca":       "Defender for Cloud Apps",
	"graph2otel": "Self-observability",
}

// collectorFacts is the base shape. Profile membership is validated separately
// so the gate can diagnose a missing declaration by collector name.
type collectorFacts = collector.Collector

// RowFor reads every registry-knowable fact off a constructed collector and
// merges in its hand-written annotation.
//
// c is constructed from its factory with zero Deps — no Graph client, no
// storage source, no credentials. That is exactly what the compile-time checks
// at the bottom of each collector file already do, and it is why this generator
// runs in a plain `go test` with no tenant.
func RowFor(c any, kind Kind, ann Annotation) (Row, error) {
	facts, ok := c.(collectorFacts)
	if !ok {
		return Row{}, fmt.Errorf("collectordoc: %T implements neither Name() nor DefaultInterval()", c)
	}
	name := facts.Name()

	prefix, _, found := strings.Cut(name, ".")
	if !found {
		return Row{}, fmt.Errorf("collectordoc: collector %q has no dotted domain prefix", name)
	}
	domain, known := domains[prefix]
	if !known {
		return Row{}, fmt.Errorf("collectordoc: collector %q has unknown domain prefix %q — add it to collectordoc.domains and give it a section", name, prefix)
	}

	profiles, volumeDefaults, err := collector.ProfilePolicy(facts)
	if err != nil {
		return Row{}, fmt.Errorf("collectordoc: %w", err)
	}
	row := Row{
		Name:               name,
		Profiles:           profiles,
		HighVolumeDefaults: volumeDefaults,
		Domain:             domain,
		Kind:               kind,
		Interval:           facts.DefaultInterval(),
		Transport:          collector.TransportOf(facts),
		Ann:                ann,
	}

	// Optional interfaces, asserted exactly as the composition root asserts
	// them, so the doc reports the gating the tenant loop will actually apply.
	if e, ok := c.(interface{ Experimental() bool }); ok {
		row.Experimental = e.Experimental()
	}
	if h, ok := c.(interface{ HighVolume() bool }); ok {
		row.HighVolume = h.HighVolume()
	}
	if u, ok := c.(interface{ AppOnlyUnsupported() bool }); ok {
		row.AppOnlyUnsupported = u.AppOnlyUnsupported()
	}
	if r, ok := c.(license.CapabilityRequirer); ok {
		row.Capability = r.RequiredCapability()
	}
	if p, ok := c.(preflight.PermissionRequirer); ok {
		row.Permissions = p.RequiredPermissions()
	}
	if w, ok := c.(interface{ Lag() time.Duration }); ok {
		row.Lag = w.Lag()
	}

	if kind == KindBlob {
		cfg, ok := blobConfig(c)
		if !ok {
			return Row{}, fmt.Errorf("collectordoc: blob collector %q exposes no blobpipeline.BlobCollector — the container cannot be read from the registry", name)
		}
		row.Container = cfg.Container
		row.EventHubCategory = cfg.DiagnosticCategory()
		row.CursorKey = cfg.CursorKey
		if row.CursorKey == "" {
			// Mirror blobpipeline's own default. The doc must show the EFFECTIVE
			// key, because that is what two collectors would collide on (#135).
			row.CursorKey = cfg.Container
		}
	}
	return row, nil
}

func blobConfig(c any) (blobpipeline.ContainerConfig, bool) {
	mapped, ok := c.(interface {
		DiagnosticConfig() blobpipeline.ContainerConfig
	})
	if !ok {
		return blobpipeline.ContainerConfig{}, false
	}
	return mapped.DiagnosticConfig(), true
}

// DiffNames compares the registered collector names against the annotation
// keys. missing means a collector shipped with no prose (the drift this package
// exists to catch); extra means an annotation outlived its collector, or names a
// collector that never existed — `purview.labels` was exactly that, a doc row
// for something that is really two collectors.
func DiffNames(registered []string, anns map[string]Annotation) (missing, extra []string) {
	have := map[string]bool{}
	for _, n := range registered {
		have[n] = true
		if _, ok := anns[n]; !ok {
			missing = append(missing, n)
		}
	}
	for n := range anns {
		if !have[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

// CheckAnnotations reports whether every registered collector has prose and
// every annotation still has a collector. It is the drift gate's core: a new
// collector fails here, by name, with the file to edit.
func CheckAnnotations(registered []string) error {
	missing, extra := DiffNames(registered, annotations)
	var problems []string
	if len(missing) > 0 {
		problems = append(problems, fmt.Sprintf(
			"%d registered collector(s) have no annotation in internal/collectordoc/annotations.go — "+
				"add one (what it collects, its endpoint(s), what it emits) so the reference documents it:\n  %s",
			len(missing), strings.Join(missing, "\n  ")))
	}
	if len(extra) > 0 {
		problems = append(problems, fmt.Sprintf(
			"%d annotation(s) in internal/collectordoc/annotations.go match no registered collector — "+
				"a stale rename, or a row for something that was never one collector:\n  %s",
			len(extra), strings.Join(extra, "\n  ")))
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "\n\n"))
	}
	return nil
}

// Rows builds the full row set from a registry snapshot: the constructed
// collectors from collectors.All(), WindowAll(), BlobAll() and O365All()
// respectively, each already built from its factory with zero Deps.
//
// They arrive as []any so this package never imports internal/collectors — it
// reads every fact through the same optional interfaces the composition root
// asserts on, which is what keeps the doc honest about what will actually run.
//
// EVERY registration path must be passed here. A path this function does not
// walk is invisible to the reference AND to all three drift gates — which then
// pass because they are blind, not because they are satisfied. That is exactly
// what happened when O365All() landed (#100) without being added here: the
// annotation gate went green over a collector it could not see. The current
// signature names all seven construction paths; adding an eighth changes it in
// the same commit.
//
// O365 collectors are KindWindow because that is what they are: they register
// via RegisterWindow and their cursor is a time watermark. Their source being a
// second first-party API rather than Graph is not a cursor distinction, and the
// kind split here is about the cursor. (Contrast blob collectors, which get
// their own kind because a byte-offset-per-blob cursor genuinely cannot express
// a [from, to] window.)
//
// root is the repo root (e.g. filepath.Join("..", "..") from a test two
// directories under it), used to resolve each collector's package back to its
// testdata/signals.json golden (#140, see signals.go). A collector whose
// package has no golden hard-errors here — the same convention blobConfig
// uses for a missing container: a blank signal cell would be a silently wrong
// doc, which is what this whole package exists to prevent.
func Rows(snapshot, window, blob, o365, mdca, exo, hunt []any, root string) ([]Row, error) {
	var rows []Row
	categories := map[string]string{}
	for _, group := range []struct {
		kind Kind
		cs   []any
	}{{KindSnapshot, snapshot}, {KindWindow, window}, {KindBlob, blob}, {KindWindow, o365}, {KindWindow, mdca}, {KindSnapshot, exo}, {KindSnapshot, hunt}} {
		for _, c := range group.cs {
			facts, ok := c.(collectorFacts)
			if !ok {
				return nil, fmt.Errorf("collectordoc: %T is not a collector", c)
			}
			row, err := RowFor(c, group.kind, annotations[facts.Name()])
			if err != nil {
				return nil, err
			}
			if group.kind == KindBlob {
				cfg, _ := blobConfig(c)
				if row.EventHubCategory == "" || cfg.Map == nil || !strings.EqualFold(row.Ann.Category, row.EventHubCategory) {
					return nil, fmt.Errorf("collectordoc: diagnostic collector %q has no consistent Event Hub category or mapper", row.Name)
				}
				if prior, ok := categories[row.EventHubCategory]; ok {
					return nil, fmt.Errorf("collectordoc: %q and %q claim Event Hub category %q", prior, row.Name, row.EventHubCategory)
				}
				categories[row.EventHubCategory] = row.Name
			}
			pkgDir, err := packageDir(c)
			if err != nil {
				return nil, err
			}
			sig, err := loadSignals(root, pkgDir)
			if err != nil {
				return nil, err
			}
			row.Signals = sig
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// section is one rendered table: a (domain, kind) pair with its heading.
type section struct {
	domain string
	kind   Kind
	title  string
}

// sections fixes the order the tables render in. A (domain, kind) pair absent
// from this list is an error in Render — the same "force a decision" rule the
// domains map applies.
var sections = []section{
	{"Entra ID", KindSnapshot, "Entra ID — metrics (snapshot collectors)"},
	{"Entra ID", KindWindow, "Entra ID — logs (window collectors)"},
	{"Entra ID", KindBlob, "Entra ID — logs (blob collectors)"},
	{"Intune", KindSnapshot, "Intune — metrics (snapshot collectors)"},
	{"Intune", KindWindow, "Intune — logs (window collectors)"},
	{"Intune", KindBlob, "Intune — logs (blob collectors)"},
	{"M365", KindWindow, "M365 — logs (window collectors)"},
	{"M365", KindSnapshot, "M365 — metrics (snapshot collectors)"},
	{"Teams", KindWindow, "Teams - logs (window collectors)"},
	{"Teams", KindSnapshot, "Teams - metrics (snapshot collectors)"},
	{"Purview", KindSnapshot, "Purview — metrics (snapshot collectors)"},
	{"Purview", KindWindow, "Purview — logs (window collectors)"},
	{"Defender", KindBlob, "Defender — logs (blob collectors)"},
	// Defender's only non-blob section (#233). Quarantine queue depth is a
	// metric-shaped state snapshot reached over the Exchange Online admin API,
	// not an advanced-hunting table, so it renders with the Graph-shaped columns
	// rather than the blob ones — its endpoint and role are not a container and
	// a Storage role.
	{"Defender", KindSnapshot, "Defender — metrics (snapshot collectors)"},
	// MDCA reaches two entirely different services that happen to share a domain
	// name (#361): mdca.discovery_parse polls the legacy portal API with a static
	// token, while mdca.cloud_discovery is ordinary Graph beta. They are separated
	// by kind here rather than by transport because that is what the table columns
	// key off, but a reader comparing the two rows should not assume one endpoint.
	{"Defender for Cloud Apps", KindSnapshot, "Defender for Cloud Apps — metrics (snapshot collectors)"},
	{"Defender for Cloud Apps", KindWindow, "Defender for Cloud Apps — logs (window collectors)"},
	{"Self-observability", KindSnapshot, "Self-observability — metrics (snapshot collectors)"},
}

// headers is the column set per kind. Blob collectors get their own: they poll
// no Graph endpoint, declare no Graph scope, and emit no metrics (#128), so
// Graph-shaped columns would be three blanks and a lie.
var headers = map[Kind][]string{
	KindSnapshot: {"Collector", "Profiles", "Collects", "Intrinsic transport", "Graph endpoint(s)", "Required scope(s)", "License / beta / volume", "Interval", "Metric namespace"},
	KindWindow:   {"Collector", "Profiles", "Collects", "Intrinsic transport", "Graph endpoint(s)", "Required scope(s)", "License / beta / volume", "Interval", "Lag", "Log event"},
	KindBlob:     {"Collector", "Profiles", "Collects", "Intrinsic transport", "Container (diagnostic category)", "Blob cursor key", "Blob role", "Event Hub category (source: eventhub)", "License / beta / volume", "Interval", "Log event"},
}

// Render turns rows into the generated block: one markdown table per non-empty
// section, in the fixed section order, with collectors in registration order
// within each.
func Render(rows []Row) (string, error) {
	byKey := map[string][]Row{}
	for _, r := range rows {
		byKey[sectionKey(r.Domain, r.Kind)] = append(byKey[sectionKey(r.Domain, r.Kind)], r)
	}

	var b strings.Builder
	b.WriteString(AvailabilityContract())
	b.WriteString("\n\n")
	placed := 0
	for _, s := range sections {
		got := byKey[sectionKey(s.domain, s.kind)]
		if len(got) == 0 {
			continue
		}
		placed += len(got)
		fmt.Fprintf(&b, "## %s\n\n", s.title)
		cols := headers[s.kind]
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cols, " | "))
		fmt.Fprintf(&b, "|%s\n", strings.Repeat(" --- |", len(cols)))
		for _, r := range got {
			cells, err := cellsFor(r)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
		}
		b.WriteString("\n")
	}
	if placed != len(rows) {
		return "", fmt.Errorf("collectordoc: %d of %d collectors fell outside every declared section — add the missing (domain, kind) pair to collectordoc.sections", len(rows)-placed, len(rows))
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

func sectionKey(domain string, kind Kind) string { return fmt.Sprintf("%s/%d", domain, kind) }

// cellsFor renders one row against its kind's column set.
func cellsFor(r Row) ([]string, error) {
	base := []string{code(r.Name), scopes(r.Profiles.Names()), esc(r.Ann.Collects), code(string(r.Transport))}
	switch r.Kind {
	case KindSnapshot:
		return append(base, esc(or(r.Ann.Source, "—")), scopes(r.Permissions), gatingCell(r), dur(r.Interval), esc(or(signalCell(r), "—"))), nil
	case KindWindow:
		return append(base, esc(or(r.Ann.Source, "—")), scopes(r.Permissions), gatingCell(r), dur(r.Interval), dur(r.Lag), esc(or(signalCell(r), "—"))), nil
	case KindBlob:
		return append(base, containerCell(r), code(r.CursorKey), "`Storage Blob Data Reader`", code(r.EventHubCategory), gatingCell(r), dur(r.Interval), esc(or(signalCell(r), "—"))), nil
	}
	return nil, fmt.Errorf("collectordoc: collector %q has unknown kind %d", r.Name, r.Kind)
}

// containerCell pairs the registry-read container with the hand-written
// diagnostic-settings category it comes from — the category's casing is lost in
// the container name, which Azure Monitor lowercases.
func containerCell(r Row) string {
	if r.Ann.Category == "" {
		return code(r.Container)
	}
	return code(r.Container) + " (" + esc(r.Ann.Category) + ")"
}

// gatingCell renders the License / beta column: the registry's declared facts
// first, then any hand-written nuance in parentheses.
//
// A collector with NO declared whole-collector capability may still omit a
// sub-signal. Those partial requirements come from the canonical availability
// metadata, while Annotation.Gating carries the operational nuance.
func gatingCell(r Row) string {
	var facts []string
	if r.Capability != "" {
		facts = append(facts, code("needs-license/"+string(r.Capability)))
	}
	for _, requirement := range availability.PartialRequirements(r.Name) {
		facts = append(facts, code(
			"partial-license/"+string(requirement.Limitation)+":"+string(requirement.MissingCapability),
		))
	}
	if r.Experimental {
		facts = append(facts, "`beta`")
	}
	if r.AppOnlyUnsupported {
		facts = append(facts, "`app-only unsupported opt-in`")
	}
	if r.HighVolume {
		if r.HighVolumeDefaults != 0 {
			facts = append(facts, "`high volume, default on with teams`")
		} else {
			facts = append(facts, "`high-volume opt-in`")
		}
	}
	note := esc(r.Ann.Gating)
	switch {
	case len(facts) == 0 && note == "":
		return "—"
	case len(facts) == 0:
		return note
	case note == "":
		return strings.Join(facts, ", ")
	default:
		return strings.Join(facts, ", ") + " (" + note + ")"
	}
}

// AvailabilityContract renders the closed availability vocabulary directly from
// the Go contract. Adding a state, reason, or allowed pair there therefore
// changes the generated reference and its golden gate in the same change.
func AvailabilityContract() string {
	var b strings.Builder
	b.WriteString("## Collector availability\n\n")
	b.WriteString("Every configured tenant has one current availability point for each logical collector: `graph2otel.collector.availability` (Prometheus-normalized `graph2otel_collector_availability`), a value-1 gauge with `tenant_id`, `io.m7kni.exporter.collector.name`, `collector.transport`, `state`, and `reason`. `collector.transport` is the resolved transport selected for that tenant; the reference tables below show each registration candidate's intrinsic transport. This is deliberately distinct from log-only `ingest_transport`, which describes the transport that produced an individual record and is never used for availability.\n\n")
	b.WriteString("The admin status JSON adds bounded `limitations` (the omitted sub-signals) and `missing_capabilities` (the exact entitlements that would restore them or a whole blocked collector). These details stay out of metric labels.\n\n")
	b.WriteString("`healthy_empty` means the source answered successfully with zero rows; it proves a successful zero-row source response, not that graph2otel observed data. `limited` / `partial_license` means the configured collector is running with a documented capability subset and is non-alerting. `disabled` and `covered` are intentional absence; `degraded`, `failed`, and `startup_failed` are failure states.\n\n")
	b.WriteString("| State | Reason |\n| --- | --- |\n")
	for _, state := range availability.States() {
		for _, reason := range availability.Reasons() {
			if availability.ValidPair(state, reason) {
				fmt.Fprintf(&b, "| `%s` | `%s` |\n", state, reason)
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// scopes renders the declared Graph permissions in DECLARATION order — the
// collector author's grouping (primary scope first) carries meaning that
// sorting would destroy.
func scopes(perms []string) string {
	if len(perms) == 0 {
		return "—"
	}
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = code(p)
	}
	return strings.Join(out, ", ")
}

// dur renders a duration the way an operator writes it in the `collectors:`
// config block: 15m, 1h, 24h — not Go's 15m0s / 1h0m0s.
//
// Computed from the unit rather than trimmed off d.String(): "30m0s" ends with
// "0m0s", so trimming zero suffixes eats the trailing digit and renders 30m as
// "3". That produces a wrong doc rather than an error, which is exactly the
// class of failure this package exists to prevent.
func dur(d time.Duration) string {
	switch {
	case d == 0:
		return "—"
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	case d%time.Second == 0:
		return fmt.Sprintf("%ds", d/time.Second)
	}
	return d.String()
}

func code(s string) string {
	if s == "" {
		return "—"
	}
	return "`" + s + "`"
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// esc escapes pipes so a prose cell containing one ("debug | info") cannot
// break the markdown table out from under the row.
func esc(s string) string {
	if s == "" {
		return ""
	}
	return strings.ReplaceAll(s, "|", `\|`)
}

// Splice replaces the generated block inside doc with block, leaving every
// hand-written byte outside the markers untouched. A doc with no markers is an
// error rather than an append: silently bolting a table onto the end of a
// hand-written page is worse than failing.
func Splice(doc, block string) (string, error) {
	return spliceBlock(doc, block, beginMarker, endMarker)
}

// SpliceTeamsPermissions replaces the generated minimum-scope list from the
// same requirements that preflight computes for a default Teams-only tenant.
func SpliceTeamsPermissions(doc string, reqs []preflight.CollectorReq) (string, error) {
	seen := map[string]bool{}
	var perms []string
	for _, req := range reqs {
		for _, perm := range req.Permissions {
			if !seen[perm] {
				perms = append(perms, perm)
				seen[perm] = true
			}
		}
	}
	sort.Strings(perms)
	for i, perm := range perms {
		perms[i] = "- " + code(perm)
	}
	return spliceBlock(doc, strings.Join(perms, "\n"),
		"<!-- BEGIN GENERATED TEAMS PROFILE SCOPES -->", "<!-- END GENERATED TEAMS PROFILE SCOPES -->")
}

func spliceBlock(doc, block, begin, end string) (string, error) {
	start := strings.Index(doc, begin)
	stop := strings.Index(doc, end)
	if start < 0 || stop < start {
		return "", fmt.Errorf("collectordoc: generated-block markers not found (expected %q ... %q)", begin, end)
	}
	return doc[:start] + begin + "\n\n" + block + "\n\n" + doc[stop:], nil
}
