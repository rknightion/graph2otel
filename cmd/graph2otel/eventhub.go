package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/rknightion/graph2otel/internal/admin"
	"github.com/rknightion/graph2otel/internal/auth"
	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/config"
	"github.com/rknightion/graph2otel/internal/eventhubpipeline"
	"github.com/rknightion/graph2otel/internal/license"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// eventHubRoute is a transport variant of a diagnostic collector. Keep its
// config name, license, profile and duplicate peers. It is not a new factory
// path and cannot acquire a mapper outside the diagnostic registry.
type eventHubRoute struct{ availabilityCandidate }

func (r eventHubRoute) Name() string                         { return r.availabilityCandidate.Name }
func (r eventHubRoute) DefaultInterval() time.Duration       { return eventhubpipeline.DefaultInterval }
func (r eventHubRoute) IngestTransport() telemetry.Transport { return telemetry.TransportEventHub }
func (r eventHubRoute) Profiles() collector.ProfileSet       { return r.availabilityCandidate.Profiles }
func (r eventHubRoute) HighVolumeDefaultProfiles() collector.ProfileSet {
	return r.HighVolumeDefaults
}
func (r eventHubRoute) Experimental() bool       { return r.availabilityCandidate.Experimental }
func (r eventHubRoute) HighVolume() bool         { return r.availabilityCandidate.HighVolume }
func (r eventHubRoute) AppOnlyUnsupported() bool { return r.availabilityCandidate.AppOnlyUnsupported }
func (r eventHubRoute) ConflictsWith() []string {
	return append([]string{r.Name()}, r.availabilityCandidate.ConflictsWith...)
}

func registerEventHubCollectors(
	cfg *config.Config,
	ta *auth.TenantAuth,
	caps license.Capabilities,
	store *checkpoint.Store,
	logger *slog.Logger,
	selfIdentity tenantSelfIdentity,
	registry *collector.Registry,
	skips map[admin.SkipKey]string,
	factories []collectors.BlobFactory,
	inventory []availability.Static,
	failures *[]availabilityStartupFailure,
	diagnostics telemetry.Emitter,
) (availability.Reason, error) {
	settings := cfg.TenantEventHub(ta.TenantID)
	if !settings.Configured() {
		return "", nil
	}
	deps := collectors.BlobDeps{
		TenantID: ta.TenantID, Logger: logger, Store: store,
		MetricRecencyWindow: cfg.BlobMetricRecencyWindow(ta.TenantID),
	}
	selfIdentity.applyBlob(&deps)
	reader := &eventhubpipeline.Consumer{
		Hub: eventhubpipeline.Hub{Namespace: settings.Namespace, Name: settings.Hub,
			ConsumerGroup: settings.ConsumerGroup, ConnectionStringFile: settings.ConnectionStringFile},
		Credential: ta.Cred, TenantID: ta.TenantID, Store: store, Logger: logger,
		Diagnostics: telemetry.WithTenant(diagnostics, ta.TenantID),
		Routes:      make(map[string]blobpipeline.ContainerConfig),
	}
	var members []collector.Collector
	var cadence time.Duration
	for _, factory := range factories {
		c := factory(deps)
		if cfg.CollectorSource(ta.TenantID, c.Name()) != "eventhub" {
			continue
		}
		route := eventHubRoute{newAvailabilityCandidate(c, availabilityFamilyBlob)}
		route.Transport = telemetry.TransportEventHub
		if !runtimeCollectorReady(route, route.availabilityCandidate, inventory, failures, logger) {
			continue
		}
		if interval, ok := gateCollector(c, ta, cfg, caps, logger, skips); ok {
			if interval <= 0 {
				interval = route.DefaultInterval()
			}
			mapped, ok := c.(interface {
				DiagnosticConfig() blobpipeline.ContainerConfig
			})
			if !ok {
				return "", fmt.Errorf("diagnostic collector %q does not expose its envelope mapper", c.Name())
			}
			spec := mapped.DiagnosticConfig()
			category := spec.DiagnosticCategory()
			if category == "" || spec.Map == nil {
				return "", fmt.Errorf("diagnostic collector %q has no Event Hub category or mapper", c.Name())
			}
			if prior, found := reader.Routes[category]; found {
				return "", fmt.Errorf("diagnostic collectors %q and %q claim the same Event Hub category", prior.CollectorName, c.Name())
			}
			spec.CollectorName = c.Name()
			reader.Routes[category] = spec
			members = append(members, route)
			if cadence == 0 || interval < cadence {
				cadence = interval
			}
		}
	}
	if len(members) == 0 {
		return "", nil
	}
	if err := reader.Hub.ValidateCredential(ta.Cred); err != nil {
		logger.Error("event hub transport initialization failed", "error", err)
		for _, c := range members {
			skips[admin.SkipKey{TenantID: ta.TenantID, Collector: c.Name()}] = "event hub transport initialization failed"
		}
		return availability.ReasonTransportInitializationFailed, nil
	}
	registry.RegisterSnapshotGroup(members, cadence, reader.Poll)
	return "", nil
}
