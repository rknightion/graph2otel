package telemetry

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

const (
	// One budget for all domains, including the batch being encoded, sent or
	// retried. The budget in eventdomain.go was 32 MiB for the buffered log
	// pipeline. Leave half for staging and exporter encoding. The byte charge
	// below includes the 60 KB structured metadata budget, not just the 8 KiB
	// service-health body. There is also a separate cap for many tiny records.
	logQueueBytes   = 16 << 20
	logQueueRecords = 512

	// A smaller export working set leaves room for protobuf and compression
	// buffers. Accept no individual record that cannot fit in that working set.
	logBatchBytes    = 2 << 20
	logBatchRecords  = 512 // always <= the sink's 3,000 record ceiling
	logFlushInterval = 200 * time.Millisecond
	logExportTimeout = 5 * time.Minute
	logDrainTimeout  = 5 * time.Second // default when the shutdown caller sets no deadline
)

// logQueue is the admission and delivery boundary. Producers wait for space,
// not for acknowledgement by the sink. Only one worker materialises SDK
// records and exports, so neither domains nor retries multiply the in-flight
// batch. Closing stops admission first, then drains or accounts for all loss.
// A caller blocked on admission still holds its own current event; the queue
// copies and retains only admitted data.
type logQueue struct {
	exporter sdklog.Exporter
	loss     *deliveryTracker
	ctx      context.Context
	cancel   context.CancelFunc
	wake     chan struct{}
	done     chan struct{}

	mu      sync.Mutex
	pending []queuedLog
	bytes   int // pending and in flight, even while the worker retries
	count   int // pending and in flight
	queued  int // bytes still pending, for deciding when to take a full batch
	space   chan struct{}
	closed  bool

	// Only the export worker uses these two slices.
	work  []queuedLog
	batch []sdklog.Record
}

type queuedLog struct {
	logger log.Logger
	record log.Record
	charge int
}

func newLogQueue(exp sdklog.Exporter, loss *deliveryTracker) *logQueue {
	ctx, cancel := context.WithCancel(context.Background())
	q := &logQueue{
		exporter: exp,
		loss:     loss,
		ctx:      ctx,
		cancel:   cancel,
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		space:    make(chan struct{}),
		pending:  make([]queuedLog, 0, logQueueRecords),
		work:     make([]queuedLog, 0, logBatchRecords),
		batch:    make([]sdklog.Record, 0, logBatchRecords),
	}
	go q.run()
	return q
}

// logQueueCharge accounts for the scalar shape emitted by LogEvent. Charge
// twice the string bytes for allocator rounding and fixed headroom for record
// and attribute structures, including SDK staging. Copies below ensure small
// substrings cannot pin large Graph pages or decoder buffers in the queue.
func logQueueCharge(r log.Record, attrs []attribute.KeyValue) int {
	n := 1024 + 2*(len(r.EventName())+len(r.Body().AsString()))
	for _, kv := range attrs {
		n += 256 + 2*len(kv.Key)
		if kv.Value.Type() == attribute.STRING {
			n += 2 * len(kv.Value.AsString())
		}
	}
	return n
}

func (q *logQueue) emit(ctx context.Context, logger log.Logger, r log.Record, attrs []attribute.KeyValue) {
	charge := logQueueCharge(r, attrs)
	if charge > logBatchBytes {
		q.loss.loseLogs(logDropOversized, 1)
		return
	}
	for {
		q.mu.Lock()
		if ctx.Err() != nil || q.closed {
			q.mu.Unlock()
			q.loss.loseLogs(logDropAdmissionClosed, 1)
			return
		}
		if q.count < logQueueRecords && q.bytes+charge <= logQueueBytes {
			r.SetEventName(strings.Clone(r.EventName()))
			r.SetBody(attribute.StringValue(strings.Clone(r.Body().AsString())))
			for i, kv := range attrs {
				attrs[i].Key = attribute.Key(strings.Clone(string(kv.Key)))
				if kv.Value.Type() == attribute.STRING {
					attrs[i].Value = attribute.StringValue(strings.Clone(kv.Value.AsString()))
				}
			}
			r.AddAttributes(attrs...)
			q.pending = append(q.pending, queuedLog{logger: logger, record: r, charge: charge})
			q.count++
			q.bytes += charge
			q.queued += charge
			ready := len(q.pending) >= logBatchRecords || q.queued >= logBatchBytes
			q.mu.Unlock()
			if ready {
				q.notify()
			}
			return
		}
		space := q.space
		q.mu.Unlock()
		select {
		case <-space:
		case <-ctx.Done():
		}
	}
}

func (q *logQueue) notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// logCapture stamps each record with its LoggerProvider's resource. It is a
// synchronous, private SDK processor; it has no queue, exporter or lifecycle
// of its own. Only the worker calls these SDK loggers.
type logCapture struct{ batch *[]sdklog.Record }

func (*logCapture) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (c *logCapture) OnEmit(_ context.Context, r *sdklog.Record) error {
	*c.batch = append(*c.batch, r.Clone())
	return nil
}
func (*logCapture) ForceFlush(context.Context) error { return nil }
func (*logCapture) Shutdown(context.Context) error   { return nil }

func (q *logQueue) run() {
	defer close(q.done)
	tick := time.NewTicker(logFlushInterval)
	defer tick.Stop()
	for {
		flush := false
		select {
		case <-q.ctx.Done():
		case <-q.wake:
		case <-tick.C:
			flush = true
		}
		for {
			charge, stop, lost := q.take(flush)
			if stop {
				q.loss.loseLogs(logDropShutdown, lost)
				return
			}
			if charge == 0 {
				break
			}
			q.send(charge)
			flush = false // only the first short batch needs the timer
		}
	}
}

func (q *logQueue) take(flush bool) (charge int, stop bool, lost int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.ctx.Err() != nil {
		n := len(q.pending)
		clear(q.pending)
		q.pending = q.pending[:0]
		q.count = 0
		q.bytes = 0
		q.queued = 0
		// Only Shutdown cancels the worker: admission is already closed.
		return 0, true, n
	}
	if len(q.pending) == 0 {
		return 0, q.closed, 0
	}
	if !flush && !q.closed && len(q.pending) < logBatchRecords && q.queued < logBatchBytes {
		return 0, false, 0
	}
	n := 0
	for n < min(logBatchRecords, len(q.pending)) && charge+q.pending[n].charge <= logBatchBytes {
		charge += q.pending[n].charge
		n++
	}
	q.work = append(q.work, q.pending[:n]...)
	remaining := copy(q.pending, q.pending[n:])
	clear(q.pending[remaining:])
	q.pending = q.pending[:remaining]
	q.queued -= charge
	return charge, false, 0
}

func (q *logQueue) send(charge int) {
	for i := range q.work {
		q.work[i].logger.Emit(context.Background(), q.work[i].record)
	}
	n := len(q.work)
	clear(q.work)
	q.work = q.work[:0]

	ctx, cancel := context.WithTimeout(q.ctx, logExportTimeout)
	err := q.exporter.Export(ctx, q.batch)
	cancel()
	clear(q.batch)
	q.batch = q.batch[:0]

	q.mu.Lock()
	q.count -= n
	q.bytes -= charge
	close(q.space)
	q.space = make(chan struct{})
	q.mu.Unlock()

	var partial *logPartialRejection
	switch {
	case err == nil:
	case errors.As(err, &partial):
		switch {
		case partial.rejected == 0:
			otel.Handle(errors.New("OTLP log export reported a warning without rejecting any records"))
		case partial.rejected < 0 || partial.rejected > int64(n):
			// A malformed count cannot establish which records arrived.
			q.loss.loseLogs(logDropExport, n)
		default:
			q.loss.loseLogs(logDropRejected, int(partial.rejected))
		}
	case q.ctx.Err() != nil:
		q.loss.loseLogs(logDropShutdown, n)
	default:
		q.loss.loseLogs(logDropExport, n)
	}
}

func (q *logQueue) shutdown(ctx context.Context) error {
	q.mu.Lock()
	q.closed = true
	close(q.space)
	q.space = make(chan struct{})
	q.mu.Unlock()
	// Enforce the shutdown deadline even for an export already in retry. Join
	// the worker before closing the exporter or taking the final metric count.
	stop := context.AfterFunc(ctx, q.cancel)
	defer stop()
	if ctx.Err() != nil {
		q.cancel()
	}
	q.notify()
	<-q.done
	q.cancel()
	return ctx.Err()
}
