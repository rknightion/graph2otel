package teams

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetrytest"
)

// fakeGraph maps request URLs to canned bodies (or errors), satisfying
// collectors.GraphClient so Collect runs with no live Graph call.
type fakeGraph struct {
	mu     sync.RWMutex
	bodies map[string]string
	errs   map[string]error
}

func (f *fakeGraph) RawGet(ctx context.Context, url string) ([]byte, error) {
	return f.RawGetWithHeaders(ctx, url, nil)
}

func (f *fakeGraph) RawGetWithHeaders(_ context.Context, url string, _ map[string]string) ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if err, ok := f.errs[url]; ok {
		return nil, err
	}
	return []byte(f.bodies[url]), nil
}

var _ collectors.GraphClient = (*fakeGraph)(nil)

const base = "https://graph.microsoft.com/v1.0"
const listURL = base + teamsListPath

func detailURL(id string) string { return base + "/teams/" + id + "?$select=isArchived,summary" }

// listBody mirrors the live /teams shape (2026-07-19): only id/displayName/
// description/visibility populated. Four teams: public + private (visibility),
// one guest team, plus synthetic ownerless + archived-ownerless fixtures (a live
// ownerless team can't be created — Microsoft blocks removing the last owner).
const listBody = `{"value":[
	{"id":"t-public","displayName":"g2o-test-public","description":"x","visibility":"public"},
	{"id":"t-private","displayName":"g2o-test-private","description":"x","visibility":"private"},
	{"id":"t-guest","displayName":"g2o-test-guest","description":"x","visibility":"private"},
	{"id":"t-orphan","displayName":"orphan","description":"x","visibility":"private"},
	{"id":"t-archived","displayName":"wound-down","description":"x","visibility":"private"}
]}`

func sample() *fakeGraph {
	return &fakeGraph{bodies: map[string]string{
		listURL: listBody,
		// live-captured summary shape
		detailURL("t-public"):   `{"isArchived":false,"summary":{"ownersCount":1,"membersCount":1,"guestsCount":0}}`,
		detailURL("t-private"):  `{"isArchived":false,"summary":{"ownersCount":1,"membersCount":1,"guestsCount":0}}`,
		detailURL("t-guest"):    `{"isArchived":false,"summary":{"ownersCount":1,"membersCount":1,"guestsCount":1}}`,
		detailURL("t-orphan"):   `{"isArchived":false,"summary":{"ownersCount":0,"membersCount":3,"guestsCount":0}}`,
		detailURL("t-archived"): `{"isArchived":true,"summary":{"ownersCount":0,"membersCount":2,"guestsCount":0}}`,
	}}
}

const betaBase = "https://graph.microsoft.com/beta"

func installedAppsURL(id string) string {
	return betaBase + "/teams/" + id + "/installedApps?$expand=teamsApp"
}
func channelsURL(id string) string { return betaBase + "/teams/" + id + "/channels" }

// sampleTeamID is a synthetic team ID used across the installed-apps and
// channels fixtures.
const sampleTeamID = "00000000-0000-0000-0000-000000000001"

// installedAppsBody exercises two store apps (RSC empty,
// distributionMethod=store) plus one sideloaded app carrying an RSC grant.
const installedAppsBody = `{"@odata.count":3,"value":[
	{"id":"inst-activity","grantedResourceSpecificApplicationPermissions":[],"consentedPermissionSet":null,
	 "scopeInfo":{"scope":"team","teamId":"` + sampleTeamID + `"},
	 "teamsApp":{"id":"00000000-0000-0000-0000-000000000002","externalId":null,"displayName":"Activity","distributionMethod":"store"}},
	{"id":"inst-calling","grantedResourceSpecificApplicationPermissions":[],"consentedPermissionSet":null,
	 "scopeInfo":{"scope":"team","teamId":"` + sampleTeamID + `"},
	 "teamsApp":{"id":"00000000-0000-0000-0000-000000000003","externalId":null,"displayName":"Calling","distributionMethod":"store"}},
	{"id":"inst-side","grantedResourceSpecificApplicationPermissions":["ChannelMessage.Read.Group","TeamMember.Read.Group"],"consentedPermissionSet":null,
	 "scopeInfo":{"scope":"team","teamId":"` + sampleTeamID + `"},
	 "teamsApp":{"id":"synthetic-sideloaded-id","externalId":"ext-123","displayName":"g2o-sideloaded-probe","distributionMethod":"sideloaded"}}
]}`

// channelsBody exercises one standard channel plus one private channel.
const channelsBody = `{"@odata.count":2,"value":[
	{"id":"19:standard@thread.tacv2","createdDateTime":"2026-07-23T08:23:24.837Z","displayName":"general","description":"teamtest",
	 "email":"teamtest@example.invalid","tenantId":"00000000-0000-0000-0000-000000000010",
	 "filesFolderWebUrl":"https://example.invalid/sites/teamtest/Shared Documents/general",
	 "membershipType":"standard","isArchived":false},
	{"id":"19:private@thread.tacv2","displayName":"secret-chan","email":"","membershipType":"private","isArchived":false}
]}`

// appsChannelsSample is a single-team fixture wiring the beta installedApps +
// channels endpoints, for the #247 signals.
func appsChannelsSample() *fakeGraph {
	return &fakeGraph{bodies: map[string]string{
		listURL:                        `{"value":[{"id":"` + sampleTeamID + `","displayName":"g2o-teamtest","description":"x","visibility":"public"}]}`,
		detailURL(sampleTeamID):        `{"isArchived":false,"summary":{"ownersCount":1,"membersCount":1,"guestsCount":0}}`,
		installedAppsURL(sampleTeamID): installedAppsBody,
		channelsURL(sampleTeamID):      channelsBody,
	}}
}

func gaugeByTwo(t *testing.T, rec *telemetrytest.Recorder, name, k1, k2 string) map[[2]string]float64 {
	t.Helper()
	out := map[[2]string]float64{}
	for _, p := range rec.MetricPoints(name) {
		out[[2]string{p.Attrs[k1], p.Attrs[k2]}] = p.Value
	}
	return out
}

func gaugeBy(t *testing.T, rec *telemetrytest.Recorder, name, attrKey string) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, p := range rec.MetricPoints(name) {
		out[p.Attrs[attrKey]] = p.Value
	}
	return out
}

func gaugeScalar(t *testing.T, rec *telemetrytest.Recorder, name string) float64 {
	t.Helper()
	pts := rec.MetricPoints(name)
	if len(pts) != 1 {
		t.Fatalf("%s: got %d points, want 1", name, len(pts))
	}
	return pts[0].Value
}

func TestCollectBucketsVisibilityMembershipOwnerlessGuests(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(sample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	// total by visibility: 1 public, 4 private (private+guest+orphan+archived).
	vis := gaugeBy(t, rec, metricTotal, semconv.AttrVisibility)
	if vis["public"] != 1 || vis["private"] != 4 {
		t.Errorf("teams.total by visibility = %v, want public=1 private=4", vis)
	}
	if _, ok := vis["hiddenMembership"]; !ok {
		t.Error("hiddenMembership bucket missing — the grid must emit 0 for stable baselines")
	}

	// membership by role: owners 1+1+1+0+0=3, members 1+1+1+3+2=8, guests 0+0+1+0+0=1.
	mem := gaugeBy(t, rec, metricMembership, semconv.AttrRole)
	if mem["owner"] != 3 || mem["member"] != 8 || mem["guest"] != 1 {
		t.Errorf("membership by role = %v, want owner=3 member=8 guest=1", mem)
	}

	// ownerless: t-orphan only (t-archived has 0 owners but is archived → excluded).
	if got := gaugeScalar(t, rec, metricOwnerless); got != 1 {
		t.Errorf("ownerless.total = %v, want 1 (archived-ownerless excluded)", got)
	}
	// with_guests: only t-guest.
	if got := gaugeScalar(t, rec, metricWithGuests); got != 1 {
		t.Errorf("with_guests.total = %v, want 1", got)
	}
}

func TestCollectAccountsTeamsAppsAndChannelsOnce(t *testing.T) {
	outcomes := recordoutcome.NewRecorder()
	if err := New(appsChannelsSample(), nil).Collect(
		context.Background(), telemetrytest.New().Emitter(), outcomes,
	); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	got := outcomes.Snapshot().Summarize(nil, false)
	want := recordoutcome.Counts{Fetched: 6, Mapped: 6, Emitted: 6}
	if got.Result != recordoutcome.ResultSuccess || got.Counts != want {
		t.Errorf("outcome = %#v, want success/%#v", got, want)
	}
}

func TestCollectEmitsOneLogTwinPerTeam(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(sample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	logs := rec.LogRecords()
	if len(logs) != 5 {
		t.Fatalf("emitted %d log twins, want 5 (one per team)", len(logs))
	}
	for _, l := range logs {
		if l.EventName != eventName {
			t.Errorf("event name = %q, want %q", l.EventName, eventName)
		}
	}
}

func TestOwnerlessTwinIsWarn_ArchivedIsNot(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(sample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	sev := map[string]string{}
	for _, l := range rec.LogRecords() {
		sev[l.Attrs[semconv.AttrDisplayName]] = l.SeverityText
	}
	if sev["orphan"] != "WARN" {
		t.Errorf("ownerless team severity = %q, want WARN (the actionable signal)", sev["orphan"])
	}
	if sev["wound-down"] == "WARN" {
		t.Error("archived ownerless team should NOT be WARN — archived is a desired end-state, not an orphan")
	}
	if sev["g2o-test-public"] != "INFO" {
		t.Errorf("owned team severity = %q, want INFO", sev["g2o-test-public"])
	}
}

// TestCollectForbiddenDegradesGracefully pins that a 403 on the list (scopes not
// granted) is a skip-and-log, not a collection error.
func TestCollectForbiddenDegradesGracefully(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{
		listURL: errors.New("graphclient: GET " + listURL + ": status 403: Forbidden"),
	}}
	rec := telemetrytest.New()
	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect on 403 = %v, want nil (graceful skip)", err)
	}
	if len(rec.LogRecords()) != 0 {
		t.Error("a 403 skip must emit no twins")
	}
}

func TestCollectForbiddenRecordsPermissionFailure(t *testing.T) {
	g := &fakeGraph{errs: map[string]error{
		listURL: errors.New("graphclient: GET " + listURL + ": status 403: Forbidden"),
	}}
	outcomes := recordoutcome.NewRecorder()
	if err := New(g, nil).Collect(context.Background(), telemetrytest.New().Emitter(), outcomes); err != nil {
		t.Fatalf("Collect on 403 = %v, want nil (graceful skip)", err)
	}
	got := outcomes.Snapshot().Summarize(nil, false)
	if got.Result != recordoutcome.ResultFailure || got.Cause != recordoutcome.CausePermissionDenied {
		t.Errorf("outcome = %#v, want failure/permission_denied", got)
	}
}

// TestNameAndPermissions pins the identity + least-privilege scopes.
func TestNameAndPermissions(t *testing.T) {
	c := New(sample(), nil)
	if c.Name() != "m365.teams" {
		t.Errorf("Name = %q", c.Name())
	}
	want := map[string]bool{
		"Team.ReadBasic.All":                   true,
		"TeamSettings.Read.All":                true,
		"TeamsAppInstallation.ReadForTeam.All": true,
		"Channel.ReadBasic.All":                true,
	}
	for _, p := range c.RequiredPermissions() {
		if !want[p] {
			t.Errorf("unexpected scope %q", p)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("missing scopes: %v", want)
	}
}

// TestInstalledAppsGaugeBucketsDistributionAndRSC drives the live #247 sample:
// 2 store/no-RSC apps + 1 synthetic sideloaded/RSC app, all bounded labels.
func TestInstalledAppsGaugeBucketsDistributionAndRSC(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(appsChannelsSample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	g := gaugeByTwo(t, rec, metricInstalledApps, semconv.AttrDistributionMethod, semconv.AttrHasRscPermissions)
	if g[[2]string{"store", "false"}] != 2 {
		t.Errorf("store/no-rsc = %v, want 2", g[[2]string{"store", "false"}])
	}
	if g[[2]string{"sideloaded", "true"}] != 1 {
		t.Errorf("sideloaded/rsc = %v, want 1", g[[2]string{"sideloaded", "true"}])
	}
	// Seeded grid: every closed-set combination reports, 0 when empty.
	if _, ok := g[[2]string{"organization", "false"}]; !ok {
		t.Error("organization/false bucket missing — the grid must emit 0 for stable baselines")
	}
}

func TestChannelsGaugeBucketsMembershipAndArchived(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(appsChannelsSample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	g := gaugeByTwo(t, rec, metricChannels, semconv.AttrMembershipType, semconv.AttrIsArchived)
	if g[[2]string{"standard", "false"}] != 1 {
		t.Errorf("standard/live = %v, want 1", g[[2]string{"standard", "false"}])
	}
	if g[[2]string{"private", "false"}] != 1 {
		t.Errorf("private/live = %v, want 1", g[[2]string{"private", "false"}])
	}
	if _, ok := g[[2]string{"shared", "true"}]; !ok {
		t.Error("shared/true bucket missing — the grid must emit 0 for stable baselines")
	}
}

// TestAppTwins pins one twin per installed app, the Warn condition (sideloaded OR
// any RSC grant), and that the RSC grant list is carried as a log attribute.
func TestAppTwins(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(appsChannelsSample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	var apps int
	sev := map[string]string{}
	var rscTwin *telemetrytest.LogRecord
	for i := range rec.LogRecords() {
		l := rec.LogRecords()[i]
		if l.EventName != eventNameApp {
			continue
		}
		apps++
		sev[l.Attrs[semconv.AttrAppDisplayName]] = l.SeverityText
		if l.Attrs[semconv.AttrAppDisplayName] == "g2o-sideloaded-probe" {
			r := l
			rscTwin = &r
		}
	}
	if apps != 3 {
		t.Fatalf("app twins = %d, want 3 (one per installed app)", apps)
	}
	if sev["g2o-sideloaded-probe"] != "WARN" {
		t.Errorf("sideloaded+RSC app severity = %q, want WARN", sev["g2o-sideloaded-probe"])
	}
	if sev["Activity"] != "INFO" {
		t.Errorf("store app severity = %q, want INFO", sev["Activity"])
	}
	if rscTwin == nil || rscTwin.Attrs[semconv.AttrHasRscPermissions] != "true" {
		t.Errorf("sideloaded twin has_rsc_permissions = %v, want true", rscTwin)
	}
	if rscTwin != nil && rscTwin.Attrs[semconv.AttrRscPermissions] == "" {
		t.Error("sideloaded twin must carry the RSC grant list (rsc_permissions) — the entra.consent blind spot")
	}
}

func TestChannelTwins(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(appsChannelsSample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	var chans int
	var standard *telemetrytest.LogRecord
	for i := range rec.LogRecords() {
		l := rec.LogRecords()[i]
		if l.EventName != eventNameChannel {
			continue
		}
		chans++
		if l.Attrs[semconv.AttrDisplayName] == "general" {
			r := l
			standard = &r
		}
	}
	if chans != 2 {
		t.Fatalf("channel twins = %d, want 2", chans)
	}
	if standard == nil {
		t.Fatal("standard channel twin missing")
	}
	// Per-entity detail carried on the twin, never a metric label.
	if standard.Attrs[semconv.AttrEmailAddress] != "teamtest@example.invalid" {
		t.Errorf("channel email = %q", standard.Attrs[semconv.AttrEmailAddress])
	}
	if standard.Attrs[semconv.AttrFilesFolderWebUrl] != "https://example.invalid/sites/teamtest/Shared Documents/general" {
		t.Errorf("channel files_folder_web_url = %q", standard.Attrs[semconv.AttrFilesFolderWebUrl])
	}
	if standard.Attrs[semconv.AttrMembershipType] != "standard" {
		t.Errorf("channel membership_type = %q, want standard", standard.Attrs[semconv.AttrMembershipType])
	}
}

// TestForbiddenSubResourceSkipsGauge pins that a 403 on the beta sub-resources
// (scope ungranted) SKIPS that gauge rather than emitting a misleading all-zero
// grid — and never errors the collection.
func TestForbiddenSubResourceSkipsGauge(t *testing.T) {
	g := appsChannelsSample()
	g.errs = map[string]error{
		installedAppsURL(sampleTeamID): errors.New("graphclient: GET x: status 403: Forbidden"),
		channelsURL(sampleTeamID):      errors.New("graphclient: GET x: status 403: Forbidden"),
	}
	rec := telemetrytest.New()
	if err := New(g, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect on sub-resource 403 = %v, want nil", err)
	}
	if len(rec.MetricPoints(metricInstalledApps)) != 0 {
		t.Error("installed_apps gauge must be skipped when the scope is ungranted (not an all-zero grid)")
	}
	if len(rec.MetricPoints(metricChannels)) != 0 {
		t.Error("channels gauge must be skipped when the scope is ungranted")
	}
	// The base team inventory still emits.
	if len(rec.MetricPoints(metricTotal)) == 0 {
		t.Error("team inventory must still emit when only the sub-resource scopes are missing")
	}
}

// TestNoPerEntityMetricLabels is the #112 guard at the collector level: no team
// id or displayName may appear on any metric series (the signalgate TestMain
// enforces this over the whole package too).
func TestNoPerEntityMetricLabels(t *testing.T) {
	rec := telemetrytest.New()
	if err := New(sample(), nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	rec2 := telemetrytest.New()
	if err := New(appsChannelsSample(), nil).Collect(context.Background(), rec2.Emitter(), nil); err != nil {
		t.Fatalf("Collect(apps): %v", err)
	}
	checks := []struct {
		rec  *telemetrytest.Recorder
		name string
	}{
		{rec, metricTotal}, {rec, metricMembership}, {rec, metricOwnerless}, {rec, metricWithGuests},
		{rec2, metricInstalledApps}, {rec2, metricChannels},
	}
	for _, c := range checks {
		for _, p := range c.rec.MetricPoints(c.name) {
			for k, v := range p.Attrs {
				if k == semconv.AttrId || k == semconv.AttrDisplayName ||
					k == semconv.AttrAppId || k == semconv.AttrTeamId || k == semconv.AttrRscPermissions {
					t.Errorf("%s carries per-entity label %s=%s — must never be a metric label (#112)", c.name, k, v)
				}
			}
		}
	}
}

// teamIDFromURL extracts the team id segment from a /teams/<id>... URL.
func teamIDFromURL(rawURL string) (string, bool) {
	const marker = "/teams/"
	idx := strings.Index(rawURL, marker)
	if idx < 0 {
		return "", false
	}
	rest := rawURL[idx+len(marker):]
	if end := strings.IndexAny(rest, "/?"); end >= 0 {
		rest = rest[:end]
	}
	return rest, rest != ""
}

// blockingFakeGraph tracks concurrent in-flight teams and per-team requests,
// holding detail calls briefly so concurrent chunk fetches overlap.
type blockingFakeGraph struct {
	bodies map[string]string

	mu                 sync.Mutex
	inFlightTeams      int
	maxInFlightTeams   int
	perTeamInFlight    map[string]int
	maxPerTeamInFlight int
	barrierOnce        sync.Once
	barrierCh          chan struct{}
	timerOnce          sync.Once
}

func newBlockingFakeGraph(bodies map[string]string) *blockingFakeGraph {
	return &blockingFakeGraph{
		bodies:          bodies,
		perTeamInFlight: make(map[string]int),
		barrierCh:       make(chan struct{}),
	}
}

func (f *blockingFakeGraph) RawGet(ctx context.Context, url string) ([]byte, error) {
	return f.RawGetWithHeaders(ctx, url, nil)
}

func (f *blockingFakeGraph) RawGetWithHeaders(_ context.Context, url string, _ map[string]string) ([]byte, error) {
	if teamID, ok := teamIDFromURL(url); ok {
		f.mu.Lock()
		f.perTeamInFlight[teamID]++
		if f.perTeamInFlight[teamID] > f.maxPerTeamInFlight {
			f.maxPerTeamInFlight = f.perTeamInFlight[teamID]
		}
		if f.perTeamInFlight[teamID] == 1 {
			f.inFlightTeams++
			if f.inFlightTeams > f.maxInFlightTeams {
				f.maxInFlightTeams = f.inFlightTeams
			}
		}
		if f.inFlightTeams >= 4 {
			f.barrierOnce.Do(func() { close(f.barrierCh) })
		}
		f.mu.Unlock()

		defer func() {
			f.mu.Lock()
			f.perTeamInFlight[teamID]--
			if f.perTeamInFlight[teamID] == 0 {
				f.inFlightTeams--
			}
			f.mu.Unlock()
		}()

		isDetail := strings.Contains(url, "$select=isArchived,summary")
		if isDetail {
			f.timerOnce.Do(func() {
				time.AfterFunc(150*time.Millisecond, func() {
					f.barrierOnce.Do(func() { close(f.barrierCh) })
				})
			})
			<-f.barrierCh
			// Brief hold once the barrier opens so an unbounded fan-out (>4)
			// overlaps into the same window instead of slipping past sequentially.
			time.Sleep(10 * time.Millisecond)
		} else if strings.Contains(url, "/installedApps") {
			// Brief hold so concurrent apps+channels for the same team would collide.
			time.Sleep(5 * time.Millisecond)
		}
	}
	return []byte(f.bodies[url]), nil
}

func TestCollectConcurrentChunksBoundInFlightAndKeepPerTeamSerial(t *testing.T) {
	const teamCount = 6
	var listItems []string
	bodies := map[string]string{}
	for i := 0; i < teamCount; i++ {
		id := fmt.Sprintf("t-%d", i)
		listItems = append(listItems, fmt.Sprintf(
			`{"id":%q,"displayName":"team-%d","description":"x","visibility":"private"}`, id, i,
		))
		bodies[detailURL(id)] = `{"isArchived":false,"summary":{"ownersCount":1,"membersCount":2,"guestsCount":0}}`
		bodies[installedAppsURL(id)] = `{"value":[]}`
		bodies[channelsURL(id)] = `{"value":[]}`
	}
	bodies[listURL] = `{"value":[` + strings.Join(listItems, ",") + `]}`

	fg := newBlockingFakeGraph(bodies)
	rec := telemetrytest.New()
	if err := New(fg, nil).Collect(context.Background(), rec.Emitter(), nil); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	fg.mu.Lock()
	maxTeams := fg.maxInFlightTeams
	maxPerTeam := fg.maxPerTeamInFlight
	fg.mu.Unlock()

	if maxTeams <= 1 {
		t.Errorf("max concurrent teams in flight = %d, want > 1", maxTeams)
	}
	if maxTeams > 4 {
		t.Errorf("max concurrent teams in flight = %d, want <= 4", maxTeams)
	}
	if maxPerTeam != 1 {
		t.Errorf("max concurrent requests for a single team = %d, want 1", maxPerTeam)
	}

	logs := rec.LogRecords()
	if len(logs) != teamCount {
		t.Fatalf("emitted %d log twins, want %d", len(logs), teamCount)
	}
	for i, l := range logs {
		wantID := fmt.Sprintf("t-%d", i)
		if got := l.Attrs[semconv.AttrId]; got != wantID {
			t.Errorf("log[%d] team id = %q, want %q (list order)", i, got, wantID)
		}
	}
}
