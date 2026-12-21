package o365activityclient

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/rknightion/graph2otel/internal/auth"
)

type countingTransport struct{ calls atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("unexpected request")
}

func TestTokenIsOnlySentOverHTTPS(t *testing.T) {
	ta := &auth.TenantAuth{TenantID: testTenantID, Cred: &fakeCredential{token: "test-token"}}
	if _, err := NewClient(ta, Options{BaseURL: "http://manage.office.com"}); err == nil {
		t.Error("NewClient with a cleartext base URL: want an error")
	}
	transport := &countingTransport{}
	c, err := NewClient(ta, Options{BaseURL: CloudPublicBaseURL, baseTransport: transport})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.FetchContent(t.Context(), "http://manage.office.com/api/v1.0/blob"); err == nil {
		t.Error("FetchContent of a cleartext URL: want an error")
	}
	if n := transport.calls.Load(); n != 0 {
		t.Errorf("sent %d requests, want 0", n)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var followed atomic.Int32
	other := jsonServer(t, func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = w.Write([]byte("[]"))
	})
	origin := jsonServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	c, _ := newTestClient(t, origin, nil)
	if _, err := c.FetchContent(t.Context(), origin.URL+"/blob"); err == nil {
		t.Error("FetchContent of a redirecting URL: want an error")
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("redirect was followed %d times, want 0", n)
	}
}
