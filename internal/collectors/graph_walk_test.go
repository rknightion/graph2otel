package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
)

func TestWalkValuesRejectsRepeatedOpaqueLink(t *testing.T) {
	const first = "https://graph.microsoft.com/v1.0/users?$select=id"
	const second = "https://graph.microsoft.com/v1.0/users?$skiptoken=opaque%2Btoken%3D"
	const empty = "https://graph.microsoft.com/v1.0/users?$skiptoken=opaque%2Fempty"
	g := &fakeGraph{bodies: map[string]string{
		first:  `{"value":[{"id":"a"}],"@odata.nextLink":"` + empty + `"}`,
		empty:  `{"value":[],"@odata.nextLink":"` + second + `"}`,
		second: `{"value":[{"id":"b"}],"@odata.nextLink":"` + first + `"}`,
	}}
	var ids []string
	outcomes := recordoutcome.NewRecorder()
	err := WalkValues(context.Background(), g, first, EventualHeaders(), outcomes, func(page []json.RawMessage) error {
		for _, raw := range page {
			var row struct{ ID string }
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
			ids = append(ids, row.ID)
			if len(ids) > 2 {
				return errors.New("visited a repeated page")
			}
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "repeated next link") {
		t.Fatalf("WalkValues error = %v, want repeated link", err)
	}
	if !reflect.DeepEqual(g.requestedURL, []string{first, empty, second}) || !reflect.DeepEqual(ids, []string{"a", "b"}) {
		t.Fatalf("requested %v, delivered %v; want three exact links and a, b once each", g.requestedURL, ids)
	}
	for _, headers := range g.seenHeaders {
		if headers["ConsistencyLevel"] != "eventual" || headers["Prefer"] != maxPageSizePreference {
			t.Fatalf("request headers = %v, want eventual consistency and page-size preference", headers)
		}
	}
	if cause := outcomes.Snapshot().Summarize(nil, false).Cause; cause != recordoutcome.CauseSourceError {
		t.Fatalf("cause = %v, want source error", cause)
	}
}

func TestWalkValuesVisitsBeforeRequestingNextPage(t *testing.T) {
	const first = "https://graph.microsoft.com/v1.0/users"
	const second = first + "?$skiptoken=next"
	stop := errors.New("consumer stopped")
	g := &fakeGraph{bodies: map[string]string{
		first: `{"value":[{"id":"a"}],"@odata.nextLink":"` + second + `"}`,
	}}
	err := WalkValues(context.Background(), g, first, nil, nil, func(page []json.RawMessage) error {
		if len(page) != 1 || string(page[0]) != `{"id":"a"}` {
			t.Fatalf("unexpected consumer input: %s", page)
		}
		return stop
	})
	if !errors.Is(err, stop) || !reflect.DeepEqual(g.requestedURL, []string{first}) {
		t.Fatalf("WalkValues error = %v, requests = %v; want consumer error and only the first page", err, g.requestedURL)
	}
}
