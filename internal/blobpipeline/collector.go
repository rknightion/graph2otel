package blobpipeline

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// BlobCollector is a thin collector.SnapshotCollector over one container: it
// loads the (tenant, container) blob cursor, delegates listing + ranged reads +
// emitting + cursor math to Poll, and persists as it goes. A blob-sourced
// collector is one of these plus its ContainerConfig — it does not
// re-implement any of that.
//
// Why SnapshotCollector and not WindowCollector, despite emitting logs: the
// interface split in package collector is about the CURSOR, not the signal
// shape. A WindowCollector is handed a [from, to] time range by the scheduler,
// which this engine cannot use — Azure backfills records into already-closed
// hour buckets, so blob progress is a byte offset per blob and never a
// timestamp (see checkpoint.BlobCursor). SnapshotCollector's "here is a tick,
// do your thing" contract is the exact fit, and it means the scheduler needs no
// change to drive this: panic recovery, collection self-obs, and the status page
// all work as they do for every other collector.
type BlobCollector struct {
	// NameField is returned by Name() — the stable collector identifier used in
	// self-obs attributes and as the config key.
	NameField string
	// ProfileMembership is set by registering collectors that use this adapter directly.
	ProfileMembership collector.ProfileSet
	// Interval is returned by DefaultInterval().
	Interval time.Duration
	// TenantID is the tenant this collector serves; also the tenant component
	// of the cursor key.
	TenantID string
	// Config is the container this collector consumes.
	Config ContainerConfig
	// Source lists and reads the blobs. Production wiring uses NewAzureSource.
	Source Source
	// Store persists the blob cursor across restarts.
	Store *checkpoint.Store
	// Logger records per-blob diagnostics (skipped records, read failures).
	Logger *slog.Logger
}

// NewBlobCollector returns a BlobCollector wired to persist through store. See
// the field docs for what each argument controls.
func NewBlobCollector(
	name string,
	interval time.Duration,
	tenantID string,
	cfg ContainerConfig,
	src Source,
	store *checkpoint.Store,
	logger *slog.Logger,
) *BlobCollector {
	return &BlobCollector{
		NameField: name,
		Interval:  interval,
		TenantID:  tenantID,
		Config:    cfg,
		Source:    src,
		Store:     store,
		Logger:    logger,
	}
}

// Name implements collector.Collector.
func (c *BlobCollector) Name() string { return c.NameField }

// Profiles implements collector.ProfileDeclarer for direct registrations.
func (c *BlobCollector) Profiles() collector.ProfileSet { return c.ProfileMembership }

// DiagnosticConfig exposes the captured-envelope mapping shared by the two
// diagnostic transports, including through collector-specific wrappers.
func (c *BlobCollector) DiagnosticConfig() ContainerConfig { return c.Config }

// DerivesMetrics reports whether this collector emits metrics as well as logs,
// i.e. whether its ContainerConfig sets Derive.
//
// It exists so the poll-cadence invariant can be gated on the REASON rather
// than on a hand-written list of collector names (#425): a metric-deriving
// collector must run at MetricDerivingInterval, because its tick is an input to
// #128's metric-recency gate, while a log-only one takes the slower, cheaper
// DefaultInterval. Every collector subpackage wraps *BlobCollector in a
// package-local named type, so callers assert on the method rather than on the
// concrete type — embedding promotes it.
func (c *BlobCollector) DerivesMetrics() bool { return c.Config.Derive != nil }

// DefaultInterval implements collector.Collector.
func (c *BlobCollector) DefaultInterval() time.Duration { return c.Interval }

// IngestTransport reports the transport this collector ingests over — the same
// telemetry.Transport that Collect stamps onto every record via
// telemetry.WithTransport (#141), so the admin status page (#178) and the log
// records agree by construction.
func (c *BlobCollector) IngestTransport() telemetry.Transport { return telemetry.TransportBlob }

// CheckpointState reports this container's durable progress for the admin status
// page (#178 Part B): the total bytes consumed, how many blobs are tracked, and
// the newest (lexically greatest) blob name consumed. Read read-only from the
// same cursor Collect persists; a read failure returns nil rather than erroring
// the page — the failure already surfaces as the collector's own run error.
func (c *BlobCollector) CheckpointState() *collector.CheckpointState {
	cur, err := c.Store.LoadCursor(c.TenantID, c.Config.cursorKey())
	if err != nil {
		return nil
	}
	var total int64
	var newest string
	for name, off := range cur.Offsets {
		total += off
		if name > newest {
			newest = name
		}
	}
	return &collector.CheckpointState{
		Kind:         collector.CheckpointKindBlob,
		ByteOffset:   total,
		BlobsTracked: len(cur.Offsets),
		NewestBlob:   newest,
	}
}

// Collect implements collector.SnapshotCollector: it loads this container's
// cursor, drains whatever is new, and persists as each blob advances.
//
// A cursor load failure fails the tick rather than starting from zero: an empty
// cursor would re-emit every byte of every retained blob (up to a week per
// category), so a duplicate storm is a much worse outcome than a failed tick
// the scheduler retries.
func (c *BlobCollector) Collect(
	ctx context.Context,
	e telemetry.Emitter,
	outcomes *recordoutcome.Recorder,
) error {
	cur, err := c.Store.LoadCursor(c.TenantID, c.Config.cursorKey())
	if err != nil {
		return fmt.Errorf("blobpipeline: %s: load cursor: %w", c.NameField, err)
	}
	if err := Poll(ctx, c.Config, cur, c.Source, e, c.Logger, c.Store.SaveCursor, outcomes); err != nil {
		return fmt.Errorf("blobpipeline: %s: %w", c.NameField, err)
	}
	return nil
}
