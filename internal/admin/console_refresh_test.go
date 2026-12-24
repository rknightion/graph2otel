package admin

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"

	"github.com/rknightion/graph2otel/internal/config"
)

//go:embed testdata/console_refresh.cjs
var consoleRefreshTest string

func TestConsoleRefreshLifecycle(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed; the console script test runs on the hosted runner")
	}

	s := New(config.AdminConfig{Enabled: true, RefreshInterval: 4 * time.Second}, nil, nil, nil, nil, nil, nil)
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, w.Code)
		}
		return w
	}
	input, err := json.Marshal(map[string]any{
		"page":        get("/").Body.String(),
		"status":      json.RawMessage(get("/api/status.json").Body.Bytes()),
		"cardinality": json.RawMessage(get("/api/cardinality.json").Body.Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", consoleRefreshTest)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("console script: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}
