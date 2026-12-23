package main

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

type availabilityFamily string

const (
	availabilityFamilySnapshot availabilityFamily = "snapshot"
	availabilityFamilyWindow   availabilityFamily = "window"
	availabilityFamilyBlob     availabilityFamily = "blob"
	availabilityFamilyO365     availabilityFamily = "o365"
	availabilityFamilyMDCA     availabilityFamily = "mdca"
	availabilityFamilyEXO      availabilityFamily = "exo"
	availabilityFamilyHunt     availabilityFamily = "hunt"
)

type availabilityCandidate struct {
	Name                string
	Family              availabilityFamily
	Transport           telemetry.Transport
	Profiles            collector.ProfileSet
	HighVolumeDefaults  collector.ProfileSet
	Experimental        bool
	HighVolume          bool
	AppOnlyUnsupported  bool
	Capability          license.Capability
	PartialRequirements []availability.PartialRequirement
	ConflictsWith       []string
}

type availabilityFactoryVisitor struct {
	snapshot []collectors.Factory
	window   []collectors.WindowFactory
	blob     []collectors.BlobFactory
	o365     []collectors.O365Factory
	mdca     []collectors.MDCAFactory
	exo      []collectors.EXOFactory
	hunt     []collectors.HuntFactory
}

func (v *availabilityFactoryVisitor) Snapshot(fs []collectors.Factory)     { v.snapshot = fs }
func (v *availabilityFactoryVisitor) Window(fs []collectors.WindowFactory) { v.window = fs }
func (v *availabilityFactoryVisitor) Blob(fs []collectors.BlobFactory)     { v.blob = fs }
func (v *availabilityFactoryVisitor) O365(fs []collectors.O365Factory)     { v.o365 = fs }
func (v *availabilityFactoryVisitor) MDCA(fs []collectors.MDCAFactory)     { v.mdca = fs }
func (v *availabilityFactoryVisitor) EXO(fs []collectors.EXOFactory)       { v.exo = fs }
func (v *availabilityFactoryVisitor) Hunt(fs []collectors.HuntFactory)     { v.hunt = fs }

var _ collectorFactoryVisitor = (*availabilityFactoryVisitor)(nil)

// availabilityCandidates constructs every registered collector through inert
// dependencies and records only bounded registration metadata. No factory is
// polled and no tenant client, credential, or network is required.
func availabilityCandidates() []availabilityCandidate {
	var paths availabilityFactoryVisitor
	visitRegisteredCollectorFactories(&paths)

	candidates := make([]availabilityCandidate, 0,
		len(paths.snapshot)+len(paths.window)+len(paths.blob)+len(paths.o365)+
			len(paths.mdca)+len(paths.exo)+len(paths.hunt))
	appendCandidate := func(c collector.Collector, family availabilityFamily) {
		if c == nil {
			panic(fmt.Sprintf("availability inventory: %s factory returned a nil collector", family))
		}
		candidates = append(candidates, newAvailabilityCandidate(c, family))
	}

	for _, factory := range paths.snapshot {
		appendCandidate(factory(collectors.Deps{}), availabilityFamilySnapshot)
	}
	windowDeps := snapshotWindowDeps()
	for _, factory := range paths.window {
		rw := factory(windowDeps)
		appendCandidate(rw.Collector, availabilityFamilyWindow)
	}
	for _, factory := range paths.blob {
		appendCandidate(factory(collectors.BlobDeps{}), availabilityFamilyBlob)
	}
	for _, factory := range paths.o365 {
		rw := factory(collectors.O365Deps{})
		appendCandidate(rw.Collector, availabilityFamilyO365)
	}
	for _, factory := range paths.mdca {
		rw := factory(collectors.MDCADeps{})
		appendCandidate(rw.Collector, availabilityFamilyMDCA)
	}
	for _, factory := range paths.exo {
		appendCandidate(factory(collectors.EXODeps{}), availabilityFamilyEXO)
	}
	for _, factory := range paths.hunt {
		appendCandidate(factory(collectors.HuntDeps{}), availabilityFamilyHunt)
	}

	slices.SortFunc(candidates, compareAvailabilityCandidates)
	return candidates
}

func newAvailabilityCandidate(c collector.Collector, family availabilityFamily) availabilityCandidate {
	profiles, volumeDefaults, err := collector.ProfilePolicy(c)
	if err != nil {
		panic(fmt.Sprintf("availability inventory: %v", err))
	}
	candidate := availabilityCandidate{
		Profiles:            profiles,
		HighVolumeDefaults:  volumeDefaults,
		Name:                c.Name(),
		Family:              family,
		Transport:           collector.TransportOf(c),
		PartialRequirements: availability.PartialRequirements(c.Name()),
	}
	if experimental, ok := c.(collectors.Experimental); ok {
		candidate.Experimental = experimental.Experimental()
	}
	if highVolume, ok := c.(collectors.HighVolume); ok {
		candidate.HighVolume = highVolume.HighVolume()
	}
	if unsupported, ok := c.(collectors.AppOnlyUnsupported); ok {
		candidate.AppOnlyUnsupported = unsupported.AppOnlyUnsupported()
	}
	if requirer, ok := c.(license.CapabilityRequirer); ok {
		candidate.Capability = requirer.RequiredCapability()
	}
	if declarer, ok := c.(collectors.ConflictsWith); ok {
		candidate.ConflictsWith = slices.Clone(declarer.ConflictsWith())
		slices.Sort(candidate.ConflictsWith)
		candidate.ConflictsWith = slices.Compact(candidate.ConflictsWith)
	}
	return candidate
}

func compareAvailabilityCandidates(a, b availabilityCandidate) int {
	if byName := cmp.Compare(a.Name, b.Name); byName != 0 {
		return byName
	}
	if byFamily := cmp.Compare(a.Family, b.Family); byFamily != 0 {
		return byFamily
	}
	return cmp.Compare(a.Transport, b.Transport)
}

func compareStrings(a, b string) int {
	return cmp.Compare(a, b)
}

// resolveAvailabilityInventory turns the registration-path census into exactly
// one deterministic static row per logical collector for a configured tenant.
// The only same-name alternatives are the three Graph/blob source switches.
func resolveAvailabilityInventory(
	cfg *config.Config,
	tenantID string,
	caps license.Capabilities,
	licenseKnown bool,
) []availability.Static {
	return buildAvailabilityInventory(cfg, tenantID, caps, licenseKnown, nil)
}

// buildAvailabilityInventory resolves one row per logical collector in name
// order. Startup policy sees the raw rows so failed alternatives cannot cover
// their peers, and previously covered peers can recover their original state.
func buildAvailabilityInventory(
	cfg *config.Config,
	tenantID string,
	caps license.Capabilities,
	licenseKnown bool,
	startupFailure func(availabilityCandidate, availability.Static) (availability.Reason, bool),
) []availability.Static {
	if cfg == nil {
		cfg = &config.Config{}
	}
	candidates := availabilityCandidates()
	tenant, _ := lookupTenantConfig(cfg, tenantID)
	blobConfigured := tenant.BlobIngest.AccountURL != ""
	statics := make([]availability.Static, 0, len(candidates))
	selectedCandidates := make([]availabilityCandidate, 0, len(candidates))

	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && candidates[end].Name == candidates[start].Name {
			end++
		}
		selected, fallback := selectAvailabilityCandidate(
			cfg, tenantID, candidates[start:end], blobConfigured,
		)
		statics = append(statics, resolveAvailabilityStatic(
			cfg, tenantID, &tenant, selected, caps, licenseKnown, fallback,
		))
		selectedCandidates = append(selectedCandidates, selected)
		start = end
	}

	if startupFailure != nil {
		for i, candidate := range selectedCandidates {
			if reason, failed := startupFailure(candidate, statics[i]); failed {
				statics[i].State = availability.StateStartupFailed
				statics[i].Reason = reason
				statics[i].Limitations = nil
			}
		}
	}
	applyAvailabilityCoverage(statics, selectedCandidates)
	return statics
}

func selectAvailabilityCandidate(
	cfg *config.Config,
	tenantID string,
	candidates []availabilityCandidate,
	blobConfigured bool,
) (availabilityCandidate, bool) {
	source := cfg.CollectorSource(tenantID, candidates[0].Name)
	if len(candidates) == 1 {
		candidate := candidates[0]
		if source == "eventhub" && candidate.Family == availabilityFamilyBlob {
			candidate.Transport = telemetry.TransportEventHub
		}
		return candidate, false
	}
	if len(candidates) != 2 || !allowedAvailabilityDuplicate(candidates[0].Name) {
		panic(fmt.Sprintf("availability inventory: unexplained duplicate %q", candidates[0].Name))
	}

	var graphCandidate, blobCandidate *availabilityCandidate
	for i := range candidates {
		switch candidates[i].Transport {
		case telemetry.TransportGraph:
			graphCandidate = &candidates[i]
		case telemetry.TransportBlob:
			blobCandidate = &candidates[i]
		}
	}
	if graphCandidate == nil || blobCandidate == nil {
		panic(fmt.Sprintf("availability inventory: duplicate %q is not a Graph/blob pair", candidates[0].Name))
	}
	if source == "eventhub" {
		candidate := *blobCandidate
		candidate.Transport = telemetry.TransportEventHub
		return candidate, false
	}
	if source != "blob" {
		return *graphCandidate, false
	}
	if blobConfigured {
		return *blobCandidate, false
	}
	return *graphCandidate, true
}

func resolveAvailabilityStatic(
	cfg *config.Config,
	tenantID string,
	tenant *config.TenantConfig,
	candidate availabilityCandidate,
	caps license.Capabilities,
	licenseKnown bool,
	fallback bool,
) availability.Static {
	static := availability.Static{
		Collector: candidate.Name,
		Transport: candidate.Transport,
	}

	selection := selectCollector(cfg, tenantID, candidate.Name, candidate.Profiles, candidate.HighVolumeDefaults)
	if selection.disabled != "" {
		static.State = availability.StateDisabled
		static.Reason = selection.disabled
		return static
	}
	if !availabilityTransportConfigured(cfg, tenantID, tenant, candidate) {
		static.State = availability.StateDisabled
		static.Reason = availability.ReasonTransportNotConfigured
		return static
	}
	if reason := selection.optInReason(candidate.Experimental, candidate.HighVolume, candidate.AppOnlyUnsupported); reason != "" {
		static.State = availability.StateDisabled
		static.Reason = reason
		return static
	}

	licenseDependent := candidate.Capability != "" || len(candidate.PartialRequirements) > 0
	if licenseDependent && !licenseKnown {
		static.State = availability.StateStartupFailed
		static.Reason = availability.ReasonLicenseDetectionFailed
		return static
	}
	if candidate.Capability != "" && !caps.Has(candidate.Capability) {
		missing, ok := availability.MissingCapabilityFor(candidate.Capability)
		if !ok {
			panic(fmt.Sprintf("availability inventory: unbounded capability %q", candidate.Capability))
		}
		static.State = availability.StateBlocked
		static.Reason = availability.ReasonLicenseUnavailable
		static.MissingCapabilities = []availability.MissingCapability{missing}
		return static
	}
	static.Limitations, static.MissingCapabilities = availability.MissingPartialRequirements(candidate.Name, caps)
	if len(static.Limitations) > 0 {
		static.State = availability.StateLimited
		static.Reason = availability.ReasonPartialLicense
		return static
	}

	static.State = availability.StateStarting
	if fallback {
		static.Reason = availability.ReasonTransportFallback
	} else {
		static.Reason = availability.ReasonNoCompletedRun
	}
	return static
}

// applyAvailabilityCoverage promotes an inactive collector to covered only when
// an active registered collector explicitly declares that it ships the peer's
// records. ConflictsWith is directional: the inactive declarer cannot infer
// coverage from an active peer that declares nothing. When both sides are
// active, both rows remain active so the composition root's fail-fast conflict
// check still sees the invalid double-ship configuration.
func applyAvailabilityCoverage(
	statics []availability.Static,
	candidates []availabilityCandidate,
) {
	if len(statics) != len(candidates) {
		panic("availability inventory: static and candidate census lengths differ")
	}
	index := make(map[string]int, len(statics))
	active := make([]bool, len(statics))
	for i := range statics {
		index[statics[i].Collector] = i
		active[i] = availabilityStaticActive(statics[i])
	}
	for i, candidate := range candidates {
		if !active[i] {
			continue
		}
		for _, peer := range candidate.ConflictsWith {
			peerIndex, ok := index[peer]
			if !ok {
				panic(fmt.Sprintf("availability inventory: %q declares unknown conflict peer %q", candidate.Name, peer))
			}
			if active[peerIndex] || statics[peerIndex].Reason == availability.ReasonProfileNotSelected {
				continue
			}
			statics[peerIndex].Transport = candidate.Transport
			statics[peerIndex].State = availability.StateCovered
			statics[peerIndex].Reason = availability.ReasonCoveredByAlternative
			statics[peerIndex].Limitations = nil
			statics[peerIndex].MissingCapabilities = nil
		}
	}
}

func availabilityStaticActive(static availability.Static) bool {
	switch static.State {
	case availability.StateStarting, availability.StateLimited:
		return true
	default:
		return false
	}
}

func availabilityTransportConfigured(
	cfg *config.Config,
	tenantID string,
	tenant *config.TenantConfig,
	candidate availabilityCandidate,
) bool {
	switch candidate.Family {
	case availabilityFamilyBlob:
		if candidate.Transport == telemetry.TransportEventHub {
			return cfg.TenantEventHub(tenantID).Configured()
		}
		return tenant.BlobIngest.AccountURL != ""
	case availabilityFamilyMDCA:
		return tenant.MDCA.Configured()
	case availabilityFamilyEXO:
		return tenant.ExchangeOnline.Enabled
	case availabilityFamilyHunt:
		return tenant.Hunting.Enabled
	case availabilityFamilyWindow:
		switch candidate.Transport {
		case telemetry.TransportExchangeOnline:
			return tenant.ExchangeOnline.Enabled
		case telemetry.TransportVAAC:
			return cfg.TenantVAAC(tenantID).Enabled
		}
	case availabilityFamilySnapshot:
		if candidate.Name == "graph2otel.blob_categories" {
			return tenant.BlobIngest.AccountURL != ""
		}
		if candidate.Transport == telemetry.TransportTeamsAdmin {
			return cfg.TenantTeamsAdminAPI(tenantID).Enabled
		}
	}
	return true
}

func allowedAvailabilityDuplicate(name string) bool {
	switch name {
	case "entra.directory_audits", "entra.provisioning", "entra.risk_detections":
		return true
	default:
		return false
	}
}
