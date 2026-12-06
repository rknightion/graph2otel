package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
)

// EventualHeaders returns the header set every Microsoft Graph advanced query
// requires — a `$filter` with advanced operators (`ne`, `endsWith`, `not`,
// `$count=true`), `$search`, or `$orderby` alongside `$filter`. Pass it to
// GetAllValues for such queries. Count sets this itself, so count callers don't
// need it. A fresh map is returned each call so callers can safely add keys.
func EventualHeaders() map[string]string {
	return map[string]string{"ConsistencyLevel": "eventual"}
}

// countHeaders are the headers a `$count` segment needs. Beyond
// ConsistencyLevel, a `$count` endpoint responds with a bare integer as
// text/plain and returns HTTP 415 if the request's Accept header demands
// application/json (the RawGet default) — verified live against Graph — so the
// Accept default is overridden to text/plain here.
var countHeaders = map[string]string{"ConsistencyLevel": "eventual", "Accept": "text/plain"}

// Count issues a Graph `$count` request (which returns a bare integer body) and
// parses the scalar. It always sends "ConsistencyLevel: eventual" and
// "Accept: text/plain", so callers pass the plain count URL (with any advanced
// `$filter`) and never worry about the headers. Used for the cheap,
// correctly-bounded population gauges that slice directory objects by
// attribute without paging the full collection.
func Count(ctx context.Context, g GraphClient, url string) (int64, error) {
	body, err := g.RawGetWithHeaders(ctx, url, countHeaders)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("collectors: parse count from %q: %w", strings.TrimSpace(string(body)), err)
	}
	return n, nil
}

// CountViaCollection issues an advanced count using the `$count=true` query
// parameter on a collection endpoint (rather than the `$count` path segment),
// reading `@odata.count` from the response envelope. Some filters — notably
// `signInActivity/lastSignInDateTime` — are rejected by the `/$count` segment
// (HTTP 5xx) but work via `$count=true` on the collection, verified live; this
// is the fallback for those. The caller builds the full URL including
// `$count=true` (and typically `$top=1&$select=id` to keep the payload tiny);
// ConsistencyLevel: eventual is sent automatically.
func CountViaCollection(ctx context.Context, g GraphClient, url string) (int64, error) {
	body, err := g.RawGetWithHeaders(ctx, url, EventualHeaders())
	if err != nil {
		return 0, err
	}
	var env struct {
		Count int64 `json:"@odata.count"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, fmt.Errorf("collectors: decode @odata.count from %q: %w", url, err)
	}
	return env.Count, nil
}

// maxPages is a memory backstop for buffered callers such as domains, SKU
// catalogues and policy lists. It allows 999,000 rows at the requested 999
// rows/page, or 100,000 at 100/page; short pages lower that capacity. This is
// not a tenant object quota. Use WalkValues for tenant-sized collections.
const maxPages = 1000

// maxPageSizePreference is the Prefer header value collection walks send to ask
// Graph for its largest allowed page size. 999 is the documented directory
// maximum ($top / odata.maxpagesize ceiling); Graph clamps to whatever each
// resource actually permits, so it is always safe to send. On a large
// collection (the credential-expiry applications/servicePrincipals walk, the
// Intune managedDevices fleet sweep) it cuts the absolute page count ~10x
// versus Graph's default page size, which both shortens each cycle and keeps
// the credential-expiry walk well under Graph's tighter real ~150/min
// keyCredentials sub-ceiling. On a small collection it is a no-op (still one
// page).
const maxPageSizePreference = "odata.maxpagesize=999"

// withMaxPageSize returns headers plus the max-page-size Prefer request header,
// merged non-destructively: the caller's map is never mutated, and a caller
// that already set its own Prefer keeps it (set-if-absent).
func withMaxPageSize(headers map[string]string) map[string]string {
	merged := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		merged[k] = v
	}
	if _, ok := merged["Prefer"]; !ok {
		merged["Prefer"] = maxPageSizePreference
	}
	return merged
}

// odataPage is the envelope Graph wraps a collection response in.
type odataPage struct {
	Value    []json.RawMessage `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}

func (p *odataPage) UnmarshalJSON(data []byte) error {
	var wire struct {
		Value    *[]json.RawMessage `json:"value"`
		NextLink string             `json:"@odata.nextLink"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Value == nil {
		return errors.New(`graph collection response is missing a non-null "value" field`)
	}
	p.Value = *wire.Value
	p.NextLink = wire.NextLink
	return nil
}

// GetAllValues fetches a Graph collection, following `@odata.nextLink` until
// exhausted, and returns every element as a raw JSON message for the caller to
// unmarshal into its own type. headers (may be nil) is sent on every page
// request — pass "ConsistencyLevel: eventual" when the query uses advanced
// operators. It returns an error rather than truncating if a collection somehow
// exceeds maxPages, since that signals a wrong (full-collection) use of a
// helper meant for small collections.
func GetAllValues(ctx context.Context, g GraphClient, url string, headers map[string]string) ([]json.RawMessage, error) {
	return GetAllValuesRecorded(ctx, g, url, headers, nil)
}

// GetAllValuesRecorded is GetAllValues with partial-walk outcome accounting.
// Rows buffered before a later-page failure are retryable rather than usable,
// so they close the reconciliation equation as fetched+errored and are not
// returned to the caller.
func GetAllValuesRecorded(
	ctx context.Context,
	g GraphClient,
	url string,
	headers map[string]string,
	outcomes *recordoutcome.Recorder,
) ([]json.RawMessage, error) {
	return GetAllValuesRecordedClassified(ctx, g, url, headers, outcomes, nil)
}

// CollectionErrorClassifier maps a first-page request failure to a bounded
// outcome cause. Returning CauseNone leaves an expected zero-row failure clean.
type CollectionErrorClassifier func(error) recordoutcome.Cause

// GetAllValuesRecordedClassified is GetAllValuesRecorded with caller
// classification for an immediate request failure before any page is decoded.
// Later-page failures retain the helper's source/decode classification and
// account every buffered row as fetched+errored.
func GetAllValuesRecordedClassified(
	ctx context.Context,
	g GraphClient,
	url string,
	headers map[string]string,
	outcomes *recordoutcome.Recorder,
	classify CollectionErrorClassifier,
) ([]json.RawMessage, error) {
	var out []json.RawMessage
	cause, err := walkValues(ctx, g, url, headers, maxPages, classify, func(page []json.RawMessage) error {
		out = append(out, page...)
		return nil
	})
	if err != nil {
		recordPartialPageFailure(outcomes, uint64(len(out)), cause)
		return nil, err
	}
	return out, nil
}

// WalkValues delivers each page before requesting the next, without a fixed
// page cap. It follows opaque next links, rejecting any repeated request URL.
// Headers work as in GetAllValues. The visitor must treat rows as read-only
// and should not retain them. A visitor error stops the walk immediately.
// Previous pages cannot be rolled back on error: account for rows in the
// visitor and publish whole-collection aggregates only after success. The
// helper records request and envelope failure causes, not row outcomes.
func WalkValues(ctx context.Context, g GraphClient, url string, headers map[string]string, outcomes *recordoutcome.Recorder, visit func([]json.RawMessage) error) error {
	cause, err := walkValues(ctx, g, url, headers, 0, nil, visit)
	outcomes.Cause(cause)
	return err
}

func walkValues(ctx context.Context, g GraphClient, url string, headers map[string]string, limit int, classify CollectionErrorClassifier, visit func([]json.RawMessage) error) (recordoutcome.Cause, error) {
	reqHeaders := withMaxPageSize(headers)
	seen := map[string]struct{}{}
	for next := url; next != ""; {
		if err := ctx.Err(); err != nil {
			return recordoutcome.CauseForError(err), err
		}
		if _, exists := seen[next]; exists {
			return recordoutcome.CauseSourceError, fmt.Errorf("collectors: repeated next link walking %q", url)
		}
		if limit > 0 && len(seen) >= limit {
			return recordoutcome.CauseSourceError, fmt.Errorf("collectors: pagination exceeded %d pages for %q (unbounded collection?)", limit, url)
		}
		seen[next] = struct{}{}
		body, err := g.RawGetWithHeaders(ctx, next, reqHeaders)
		if err != nil {
			cause := recordoutcome.CauseForError(err)
			if len(seen) == 1 && classify != nil {
				cause = classify(err)
			}
			return cause, err
		}
		var page odataPage
		if err := json.Unmarshal(body, &page); err != nil {
			return recordoutcome.CauseDecodeError, fmt.Errorf("collectors: decode page from %q: %w", next, err)
		}
		if err := visit(page.Value); err != nil {
			return recordoutcome.CauseNone, err
		}
		next = page.NextLink
	}
	return recordoutcome.CauseNone, nil
}

func recordPartialPageFailure(
	outcomes *recordoutcome.Recorder,
	buffered uint64,
	cause recordoutcome.Cause,
) {
	outcomes.Add(recordoutcome.OutcomeFetched, buffered)
	outcomes.Add(recordoutcome.OutcomeErrored, buffered)
	outcomes.Cause(cause)
}
