package mdcaclient

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestNewClientRequiresHTTPS(t *testing.T) {
	_, err := NewClient("t1", Options{BaseURL: "http://x.eu2.portal.cloudappsecurity.com", Token: "t"})
	if err == nil {
		t.Error("NewClient with a cleartext base URL: want an error")
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = w.Write([]byte("{}"))
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()

	c := newTestClient(t, origin)
	if _, err := c.do(t.Context(), http.MethodGet, origin.URL+"/api", nil); err == nil {
		t.Error("request that redirects: want an error")
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("redirect was followed %d times, want 0", n)
	}
}
