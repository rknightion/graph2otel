package hardwareinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/graphclient"
)

type sweepFailures struct {
	throttled uint64
	source    uint64
	decode    uint64
}

// fetchHardware returns the rows and terminal sub-request failures observed so
// far, even on abort, so the caller can account for them without emitting a
// partial result on a whole-batch error.
func (c *Collector) fetchHardware(ctx context.Context, entries []listEntry) ([]deviceRow, sweepFailures, error) {
	rows := make([]deviceRow, 0, len(entries))
	var failures sweepFailures
	for start := 0; start < len(entries); start += batchChunkSize {
		end := min(start+batchChunkSize, len(entries))
		var err error
		rows, err = c.fetchChunk(ctx, entries[start:end], rows, &failures)
		if err != nil {
			return rows, failures, fmt.Errorf("%s: $batch chunk %d: %w", collectorName, start/batchChunkSize+1, err)
		}
	}
	return rows, failures, nil
}

func (c *Collector) fetchChunk(ctx context.Context, chunk []listEntry, rows []deviceRow, failures *sweepFailures) ([]deviceRow, error) {
	pending := make([]batchSubRequest, 0, len(chunk))
	entries := make(map[string]listEntry, len(chunk))
	for i, entry := range chunk {
		id := strconv.Itoa(i)
		entries[id] = entry
		pending = append(pending, batchSubRequest{
			ID:     id,
			Method: http.MethodGet,
			URL:    fmt.Sprintf(devicePathFmt, url.PathEscape(entry.ID)),
		})
	}

	backoff := graphclient.Backoff{Base: time.Second, Max: maxBatchRetryDelay}
	for attempt := 0; len(pending) > 0; attempt++ {
		if err := ctx.Err(); err != nil {
			return rows, err
		}
		responses, err := c.postBatch(ctx, pending)
		if err != nil {
			return rows, err
		}

		var wait time.Duration
		retry := pending[:0]
		for _, req := range pending {
			sub := responses[req.ID] // absent ID gives a non-200 status of zero
			switch sub.Status {
			case http.StatusTooManyRequests, http.StatusServiceUnavailable:
				delay := backoff.Delay(attempt, retryAfter(sub.Headers))
				if attempt+1 == batchAttempts || delay > maxBatchRetryDelay {
					// Do not clamp a large server hint and retry too early.
					failures.throttled++
					continue
				}
				retry = append(retry, req)
				wait = max(wait, delay)
			case http.StatusOK:
				var row *deviceRow
				if err := json.Unmarshal(sub.Body, &row); err != nil || row == nil {
					failures.decode++
					continue
				}
				entry := entries[req.ID]
				if row.ID == "" {
					row.ID = entry.ID
				}
				if row.DeviceName == "" {
					row.DeviceName = entry.DeviceName
				}
				rows = append(rows, *row)
			default:
				failures.source++
			}
		}
		pending = retry
		if len(pending) > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return rows, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return rows, nil
}

func (c *Collector) postBatch(ctx context.Context, requests []batchSubRequest) (map[string]batchSubResponse, error) {
	body, err := json.Marshal(batchRequest{Requests: requests})
	if err != nil {
		return nil, fmt.Errorf("encode batch request: %w", err)
	}
	respBody, err := c.poster.RawPost(ctx, c.baseURL+batchPath, body, nil)
	if err != nil {
		return nil, err
	}
	var resp batchResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("decode batch response: %w", err)
	}
	byID := make(map[string]batchSubResponse, len(resp.Responses))
	for _, sub := range resp.Responses {
		byID[sub.ID] = sub
	}
	return byID, nil
}

// retryAfter reads the JSON sub-response's headers case-insensitively. An
// over-budget value is represented as just over the limit to avoid overflow.
func retryAfter(headers map[string]string) time.Duration {
	var delay time.Duration
	for key, value := range headers {
		if !strings.EqualFold(key, "Retry-After") {
			continue
		}
		value = strings.TrimSpace(value)
		seconds, err := strconv.ParseInt(value, 10, 64)
		switch {
		case seconds > int64(maxBatchRetryDelay/time.Second) && (err == nil || errors.Is(err, strconv.ErrRange)):
			return maxBatchRetryDelay + time.Second
		case err == nil && seconds >= 0:
			delay = max(delay, time.Duration(seconds)*time.Second)
		default:
			if when, err := http.ParseTime(value); err == nil {
				delay = max(delay, time.Until(when))
			}
		}
	}
	return delay
}
