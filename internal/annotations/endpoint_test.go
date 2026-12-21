package annotations

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/rknightion/graph2otel/internal/config"
)

func TestNewClientRequiresHTTPS(t *testing.T) {
	cfg := testConfig()
	cfg.URL = "http://grafana.example.com"
	if _, err := NewClient(cfg); err == nil {
		t.Error("NewClient with a cleartext URL: want an error")
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		followed.Add(1)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()

	cfg := testConfig()
	cfg.URL = origin.URL
	cfg.Token = config.Secret("test-token")
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Publish(t.Context(), Annotation{Time: fixedNow, Text: "x"}); err == nil {
		t.Error("write that redirects: want an error")
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("redirect was followed %d times, want 0", n)
	}
}
