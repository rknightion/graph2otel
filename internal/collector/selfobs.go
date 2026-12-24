package collector

import (
	"context"
	"errors"
	"time"

	"github.com/rknightion/graph2otel/internal/availability"
	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
	telesemconv "github.com/rknightion/graph2otel/internal/telemetry/semconv"
)

// Per-collector self-observability metric names. Each carries the
// telemetry.AttrCollector attribute identifying the collector that produced it,
// plus semconv.AttrTenantID when the owning Scheduler was configured with
// WithTenant, letting operators see collection health per data source per tenant.
const (
	// MetricCollectorAvailability is the complete tenant-scoped snapshot of
	// bounded current state for every configured logical collector.
	MetricCollectorAvailability = availability.MetricCollectorAvailability
	// MetricCollectorDuration is the shared histogram of the wall-clock seconds
	// a collector run took. A failed run's point carries "error.type".
	MetricCollectorDuration = telesemconv.IoM7kniExporterCollectorDurationName
	// MetricCollectorLastSuccess is the shared gauge of the unix time, in
	// seconds, at which a collector last succeeded. Nothing is reported until
	// the first success.
	MetricCollectorLastSuccess = telesemconv.IoM7kniExporterCollectorLastSuccessTimestampName
	// MetricCollectionSuccess is a gauge that is 1 for an empty or successful run,
	// and 0 for a partial or failed run (including recovered panics).
	MetricCollectionSuccess = telesemconv.CollectionSuccessName
	// MetricCollectorErrors is the shared monotonic counter incremented once per
	// collector error (each leaf error returned or logged and continued past,
	// never per bad source record), carrying an "error.type" attribute.
	MetricCollectorErrors = telesemconv.IoM7kniExporterCollectorErrorsName
	// MetricCollectionLastTimestamp is a gauge of the unix time, in seconds, at which
	// the most recent run finished.
	MetricCollectionLastTimestamp = telesemconv.CollectionLastTimestampName
	// MetricCollectionStaleness is a gauge of the seconds elapsed since this
	// collector's last *successful* run. It counts up from process start until
	// the first success (so a collector that has never succeeded shows a growing,
	// alertable value rather than an absent series) and resets to ~0 on every
	// successful run. Explicit is friendlier than deriving freshness from
	// collection.last_timestamp + collection.success.
	MetricCollectionStaleness = telesemconv.CollectionStalenessName
	// MetricCollectionBudget is a gauge of the last run's duration as a fraction of
	// the collector's poll interval (duration ÷ interval). Values near or above
	// `1` mean a collection is taking about as long as (or longer than) its interval
	// — little headroom, risk of overrun.
	MetricCollectionBudget = telesemconv.CollectionBudgetName
	// MetricCheckpointPersistErrors is a monotonic counter incremented when a
	// window collector's high-water mark fails to persist to the checkpoint
	// store (e.g. a disk error). The window itself succeeded, and both store
	// implementations advance their in-memory cursor before attempting the disk
	// write, so the next tick still polls the *next* window regardless of this
	// failure — the failed window is only re-polled after a process restart
	// (when the in-memory advance is lost and the store falls back to its last
	// successfully persisted value).
	MetricCheckpointPersistErrors = telesemconv.CheckpointPersistErrorsName
	// MetricRecordOutcomes counts source records by their bounded processing
	// outcome for each collector run.
	MetricRecordOutcomes = telesemconv.RecordOutcomesName
	// MetricSourceRecords counts exact logical source records fetched by
	// completed scheduler runs, classified by bounded traffic phase. It is
	// emitted from the same immutable #269 snapshot as MetricRecordOutcomes, so
	// its value reconciles exactly with outcome=fetched without changing #269's
	// frozen labels.
	MetricSourceRecords = telesemconv.IngestSourceRecordsName
	// MetricCollectionOutcomes counts collector runs by their reconciled result.
	MetricCollectionOutcomes = telesemconv.CollectionOutcomesName
	// MetricPayloadTypeMismatches counts otherwise-usable records whose optional
	// field carried a different JSON type than expected. It deliberately records
	// only the field name and closed JSON type values, never the field value.
	MetricPayloadTypeMismatches = telesemconv.PayloadTypeMismatchesName
)

// error.type values for MetricCollectorDuration and MetricCollectorErrors.
const (
	collectionErrorTimeout = "timeout"
	collectionErrorPanic   = "panic"
	collectionErrorGeneric = "error"
)

// collectionResult captures the outcome of a single collector run for self-obs
// emission. outcome is the authoritative health classification; err and
// panicked give the error.type classification.
type collectionResult struct {
	collector  string
	tenant     string // empty when the Scheduler has no WithTenant configured
	duration   time.Duration
	interval   time.Duration
	finishedAt time.Time
	staleness  time.Duration
	// lastSuccess is zero until the collector has succeeded once.
	lastSuccess    time.Time
	err            error
	panicked       bool
	outcome        recordoutcome.Summary
	nonFatalErrors recordoutcome.ErrorCounts
}

// collectorDurationBounds spans a single cheap request up to a report job that
// queues for the best part of an hour.
var collectorDurationBounds = []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 900, 1800, 3600}

// selfObsAttrs builds the bounded base attribute set shared by collector
// self-observability points: the collector name, plus the tenant ID when
// non-empty. Specialized metrics add only their documented bounded dimensions.
func selfObsAttrs(collector, tenant string) telemetry.Attrs {
	attrs := telemetry.Attrs{telemetry.AttrCollector: collector}
	if tenant != "" {
		attrs[semconv.AttrTenantID] = tenant
	}
	return attrs
}

// emitCollectionMetrics records the per-collector collection metrics for one run using
// the given emitter. The errors counter records each collector error (each leaf
// of a joined returned error, recovered panics, and logged non-fatal subrequest
// errors, never bad source records), and the last success is reported only once
// there has been one.
func emitCollectionMetrics(e telemetry.Emitter, res collectionResult) {
	attrs := selfObsAttrs(res.collector, res.tenant)

	failed := res.outcome.Result != recordoutcome.ResultEmpty &&
		res.outcome.Result != recordoutcome.ResultSuccess
	success := 1.0
	if failed {
		success = 0
	}
	e.Gauge(MetricCollectionSuccess, semconv.UnitDimensionless,
		"1 if the last collection result was empty or success; 0 for partial or failure.",
		success, attrs)

	e.Gauge(MetricCollectionLastTimestamp, semconv.UnitSeconds,
		"Unix time, in seconds, at which the most recent collection finished.",
		float64(res.finishedAt.Unix()), attrs)

	e.Gauge(MetricCollectionStaleness, semconv.UnitSeconds,
		"Seconds elapsed since this collector's last successful collection.",
		res.staleness.Seconds(), attrs)

	if res.interval > 0 { // guard: a zero/negative interval would make the ratio NaN (0/0) or Inf
		e.Gauge(MetricCollectionBudget, semconv.UnitDimensionless,
			"Last collection's duration as a fraction of the collector's poll interval.",
			res.duration.Seconds()/res.interval.Seconds(), attrs)
	}

	if !res.lastSuccess.IsZero() {
		e.Gauge(MetricCollectorLastSuccess, telesemconv.IoM7kniExporterCollectorLastSuccessTimestampUnit,
			telesemconv.IoM7kniExporterCollectorLastSuccessTimestampDescription,
			float64(res.lastSuccess.Unix()), attrs)
	}

	durationAttrs := attrs
	if failed {
		durationAttrs = cloneAttrs(attrs)
		durationAttrs["error.type"] = durationErrorType(res)
	}
	errorCounts := countCollectionErrors(res, failed)
	for _, item := range []struct {
		errorType string
		count     uint64
	}{
		{collectionErrorPanic, errorCounts.panic},
		{collectionErrorTimeout, errorCounts.timeout},
		{collectionErrorGeneric, errorCounts.generic},
	} {
		if item.count == 0 {
			continue
		}
		errAttrs := cloneAttrs(attrs)
		errAttrs["error.type"] = item.errorType
		e.Counter(MetricCollectorErrors, telesemconv.IoM7kniExporterCollectorErrorsUnit,
			telesemconv.IoM7kniExporterCollectorErrorsDescription, float64(item.count), errAttrs)
	}
	e.Histogram(MetricCollectorDuration, telesemconv.IoM7kniExporterCollectorDurationUnit,
		telesemconv.IoM7kniExporterCollectorDurationDescription,
		res.duration.Seconds(), collectorDurationBounds, durationAttrs)
}

func emitOutcomeMetrics(
	e telemetry.Emitter,
	collectorName, tenant string,
	transport telemetry.Transport,
	snapshot recordoutcome.Snapshot,
	summary recordoutcome.Summary,
) {
	baseAttrs := selfObsAttrs(collectorName, tenant)
	baseAttrs[semconv.AttrIngestTransport] = string(transport)

	for _, item := range []struct {
		outcome recordoutcome.Outcome
		value   uint64
	}{
		{recordoutcome.OutcomeFetched, snapshot.Counts.Fetched},
		{recordoutcome.OutcomeMapped, snapshot.Counts.Mapped},
		{recordoutcome.OutcomeEmitted, snapshot.Counts.Emitted},
		{recordoutcome.OutcomeDeduped, snapshot.Counts.Deduped},
		{recordoutcome.OutcomeFiltered, snapshot.Counts.Filtered},
		{recordoutcome.OutcomeDropped, snapshot.Counts.Dropped},
		{recordoutcome.OutcomeErrored, snapshot.Counts.Errored},
	} {
		if item.value == 0 {
			continue
		}
		attrs := cloneAttrs(baseAttrs)
		attrs["outcome"] = string(item.outcome)
		e.Counter(MetricRecordOutcomes, semconv.UnitRecords,
			"Count of source records by processing outcome.", float64(item.value), attrs)
	}

	runAttrs := cloneAttrs(baseAttrs)
	runAttrs["result"] = string(summary.Result)
	e.Counter(MetricCollectionOutcomes, semconv.UnitRuns,
		"Count of collector runs by reconciled record outcome.", 1, runAttrs)

	for _, mismatch := range snapshot.TypeMismatches {
		attrs := cloneAttrs(baseAttrs)
		attrs["field"] = mismatch.Field
		attrs["expected_type"] = mismatch.ExpectedType
		attrs["actual_type"] = mismatch.ActualType
		e.Counter(MetricPayloadTypeMismatches, semconv.UnitRecords,
			"Count of payload fields whose JSON type differed from the expected type.",
			float64(mismatch.Count), attrs)
	}
}

func emitSourceRecordMetric(
	e telemetry.Emitter,
	attribution telemetry.Attribution,
	fetched uint64,
) {
	attrs := selfObsAttrs(attribution.Collector, attribution.TenantID)
	attrs[semconv.AttrIngestTransport] = string(attribution.Transport)
	attrs[semconv.AttrTrafficClass] = string(attribution.TrafficClass)
	e.Counter(
		MetricSourceRecords,
		semconv.UnitRecords,
		"Count of logical source records fetched by completed collector runs, classified by traffic phase.",
		float64(fetched),
		attrs,
	)
}

func cloneAttrs(src telemetry.Attrs) telemetry.Attrs {
	dst := make(telemetry.Attrs, len(src)+1)
	for key, value := range src {
		dst[key] = value
	}
	return dst
}

// emitCheckpointPersistError records one MetricCheckpointPersistErrors increment
// for a collector whose checkpoint failed to persist, so a silently-failing
// checkpoint store (which stalls window progress on restart) is alertable.
func emitCheckpointPersistError(e telemetry.Emitter, collectorName, tenant string) {
	e.Counter(MetricCheckpointPersistErrors, semconv.UnitDimensionless,
		"Count of failed checkpoint high-water-mark persists, per collector.", 1,
		selfObsAttrs(collectorName, tenant))
}

type collectionErrorCounts struct {
	panic   uint64
	timeout uint64
	generic uint64
}

func (c collectionErrorCounts) total() uint64 {
	return c.panic + c.timeout + c.generic
}

// countCollectionErrors tallies errors for MetricCollectorErrors: one per
// recovered panic, one per leaf error in a returned (possibly joined) error,
// and one per non-fatal subrequest error recorded by the collector. Export-job
// collectors that log a failure, record its cause, and return nil still count
// one error; partial or failed runs caused only by bad records, payload type
// mismatches, declined permissions, or accounting mismatches count zero.
func countCollectionErrors(res collectionResult, failed bool) collectionErrorCounts {
	var counts collectionErrorCounts
	if res.panicked {
		counts.panic = 1
	}
	returned := recordoutcome.CountErrors(res.err)
	counts.timeout += returned.Timeout + res.nonFatalErrors.Timeout
	counts.generic += returned.Generic + res.nonFatalErrors.Generic

	if counts.total() == 0 && failed {
		switch res.outcome.Cause {
		case recordoutcome.CauseTimeout:
			counts.timeout = 1
		case recordoutcome.CauseSourceError:
			counts.generic = 1
		case recordoutcome.CauseDecodeError:
			if res.outcome.Counts.Errored == 0 && res.outcome.Counts.Dropped == 0 {
				counts.generic = 1
			}
		}
	}
	return counts
}

// durationErrorType classifies a failed run for MetricCollectorDuration's
// "error.type" attribute: "panic" for a recovered panic, "timeout" for a
// deadline-exceeded error or timeout cause, and "error" otherwise.
func durationErrorType(res collectionResult) string {
	if res.panicked {
		return collectionErrorPanic
	}
	if errors.Is(res.err, context.DeadlineExceeded) ||
		res.nonFatalErrors.Timeout > 0 ||
		(res.err == nil && res.outcome.Cause == recordoutcome.CauseTimeout) {
		return collectionErrorTimeout
	}
	return collectionErrorGeneric
}
