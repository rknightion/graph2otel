package eventhubpipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azeventhubs/v2"
	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/checkpoint"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// DefaultInterval keeps the shared reader near the head without busy looping
// on an empty hub.
const DefaultInterval = 5 * time.Second

const (
	batchSize      = 16 // AMQP messages, not enclosed records
	maxBatches     = 64 // per partition in one scheduled poll
	partitionSlots = 4  // limits concurrent message buffers and checkpoint writes
	requestTimeout = 10 * time.Second
)

// Consumer reads a dedicated hub for one tenant using the routes selected at
// startup. Only one poll on a Consumer may run at a time.
type Consumer struct {
	Hub         Hub
	Credential  azcore.TokenCredential
	TenantID    string
	Routes      map[string]blobpipeline.ContainerConfig
	Store       *checkpoint.Store
	Logger      *slog.Logger
	Diagnostics telemetry.Emitter
}

// Poll drains bounded batches of each partition, using the SDK reader at the
// last persisted offset (exclusive). Each partition has an independent
// checkpoint, so another partition's failure never jumps its cursor.
func (c *Consumer) Poll(ctx context.Context, runs map[string]collector.SnapshotRun) error {
	client, err := c.Hub.open(c.Credential)
	if err != nil {
		return err
	}
	defer func() {
		if err := closeConsumer(client); err != nil {
			c.Logger.Warn("event hub consumer close failed", "error", err)
		}
	}()
	metadataCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	props, err := client.GetEventHubProperties(metadataCtx, nil)
	cancel()
	if err != nil {
		return safeError("list partitions", err)
	}
	if len(props.PartitionIDs) == 0 {
		return errors.New("event hub: service returned no partitions")
	}
	for name, run := range runs {
		e := run.Emitter
		run.Emitter = telemetry.WithTransport(e, telemetry.TransportEventHub)
		runs[name] = run
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, partitionSlots)
	failures := make([]error, len(props.PartitionIDs))
	for i, id := range props.PartitionIDs {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() {
				<-slots
				if recover() != nil {
					failures[i] = errors.New("event hub: partition processing panicked")
				}
			}()
			failures[i] = c.pollPartition(ctx, client, id, runs)
		})
	}
	wg.Wait()
	return errors.Join(failures...)
}

func closeConsumer(client *azeventhubs.ConsumerClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		return safeError("close consumer", err)
	}
	return nil
}

func (c *Consumer) pollPartition(ctx context.Context, client *azeventhubs.ConsumerClient, id string, runs map[string]collector.SnapshotRun) error {
	key := c.Hub.checkpointKey()
	position, err := c.Store.LoadEventHubPosition(c.TenantID, key, id)
	if err != nil {
		return err
	}
	metadataCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	props, err := client.GetPartitionProperties(metadataCtx, id, nil)
	cancel()
	if err != nil {
		return safeError("read partition properties", err)
	}
	if props.IsEmpty {
		return nil
	}
	start := azeventhubs.StartPosition{}
	next := props.BeginningSequenceNumber
	if position.Offset == "" {
		earliest := true
		start.Earliest = &earliest
	} else {
		next = position.Sequence + 1
		if next < props.BeginningSequenceNumber || position.Sequence > props.LastEnqueuedSequenceNumber {
			return errors.New("event hub: partition checkpoint is outside retained sequence range; investigate retention or hub recreation before resetting it")
		}
		start.Offset = &position.Offset
		start.Inclusive = true
	}
	if next > props.LastEnqueuedSequenceNumber {
		return nil
	}
	// No default 300-message prefetch buffer per partition. ReceiveEvents
	// issues credit for only the current bounded batch.
	receiver, err := client.NewPartitionClient(id, &azeventhubs.PartitionClientOptions{StartPosition: start, Prefetch: -1})
	if err != nil {
		return safeError("open partition receiver", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		if err := receiver.Close(closeCtx); err != nil {
			c.Logger.Warn("event hub partition receiver close failed", "error", safeError("close receiver", err))
		}
	}()
	for n := 0; n < maxBatches && next <= props.LastEnqueuedSequenceNumber; n++ {
		count := int(min(batchSize, props.LastEnqueuedSequenceNumber-next+1))
		readCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		events, err := receiver.ReceiveEvents(readCtx, count, nil)
		cancel()
		if err != nil {
			return safeError("receive advertised partition data", err)
		}
		if len(events) == 0 {
			return errors.New("event hub: partition reports retained data but returned no messages; check receiver access")
		}
		// Validate the entire returned batch before emitting any of it. This
		// detects stale offset selectors, an expired prefix and a recreated hub
		// rather than silently advancing over a gap.
		for i, event := range events {
			if event.Offset == "" || event.SequenceNumber != next+int64(i) {
				return errors.New("event hub: receiver returned a missing offset or a non-contiguous sequence")
			}
		}
		for _, event := range events {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.emitMessage(event.Body, runs)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last := events[len(events)-1]
		position = checkpoint.EventHubPosition{Offset: last.Offset, Sequence: last.SequenceNumber}
		// LogEvent hands off to the emitter before the durable cursor advances.
		// This is not an OTLP acknowledgement. Stop this partition on failed
		// persistence so the next poll can replay at most one receive batch.
		if err := c.Store.SaveEventHubPosition(c.TenantID, key, id, position); err != nil {
			return err
		}
		next = position.Sequence + 1
	}
	return nil
}

func (c *Consumer) emitMessage(body []byte, runs map[string]collector.SnapshotRun) {
	var envelope struct {
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		c.unrouted("invalid_message", 1)
		return
	}
	var records []json.RawMessage
	if envelope.Records == nil {
		// Some publishers put a single diagnostic envelope in a message.
		records = []json.RawMessage{body}
	} else if err := json.Unmarshal(envelope.Records, &records); err != nil || records == nil {
		c.unrouted("invalid_message", 1)
		return
	}
	for _, raw := range records {
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil || record == nil {
			c.unrouted("invalid_record", 1)
			continue
		}
		category, ok := record["category"].(string)
		if !ok || category == "" {
			c.unrouted("missing_category", 1)
			continue
		}
		route, selected := c.Routes[strings.ToLower(category)]
		if !selected {
			c.unrouted("unselected_category", 1)
			continue
		}
		run, ok := runs[route.CollectorName]
		if !ok {
			// Composition is required to register every selected route. A
			// missing run must not make us checkpoint past records it owns.
			panic(fmt.Sprintf("event hub: missing registered route %q", route.CollectorName))
		}
		blobpipeline.EmitEventHubRecord(record, route, run.Emitter, c.Logger, run.Outcomes)
	}
}

func (c *Consumer) unrouted(reason string, count float64) {
	c.Diagnostics.Counter("graph2otel.eventhub.unrouted", "{record}", "Event Hub diagnostic objects not attributable to a selected collector.", count,
		telemetry.Attrs{"reason": reason})
}
