package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rknightion/graph2otel/internal/config"
)

// Endpoints that receive a token must be HTTPS; loopback HTTP stays allowed.
func TestTokenEndpointsRequireHTTPS(t *testing.T) {
	load := func(body string) error {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		yaml := "tenants:\n  - tenant_id: 00000000-0000-0000-0000-000000000001\n" + body
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			return err
		}
		return cfg.Validate()
	}
	mdca := func(url string) string {
		return "    mdca:\n      portal_url: " + url + "\n      token_file: /run/secrets/mdca_token\n"
	}
	annotations := func(url string) string {
		return "grafana_annotations:\n  url: " + url + "\n  token: test-token\n"
	}
	for name, body := range map[string]func(string) string{"mdca": mdca, "annotations": annotations} {
		if err := load(body("http://service.example.com")); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: cleartext URL: error = %v, want an https requirement", name, err)
		}
		for _, url := range []string{"https://service.example.com", "http://localhost:3000", "http://127.0.0.1:3000"} {
			if err := load(body(url)); err != nil {
				t.Errorf("%s: %s: %v", name, url, err)
			}
		}
	}
}
