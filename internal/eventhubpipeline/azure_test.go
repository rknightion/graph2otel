package eventhubpipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEventHubConnectionStringDiagnosticsAreBounded(t *testing.T) {
	const marker = "not-for-diagnostics"
	path := filepath.Join(t.TempDir(), "receiver")
	if err := os.WriteFile(path, []byte("Endpoint=sb://127.0.0.1;SharedAccessKeyName=fixture;SharedAccessKey="+marker+";UseDevelopmentEmulator="+marker), 0o600); err != nil {
		t.Fatal("write malformed test connection string")
	}
	hub := Hub{Namespace: "127.0.0.1", Name: "diagnostics", ConsumerGroup: "test", ConnectionStringFile: path}
	if err := hub.ValidateCredential(nil); err == nil || !strings.Contains(err.Error(), "invalid format") || strings.Contains(err.Error(), marker) {
		t.Fatal("reject malformed connection string without exposing its contents")
	}
	// The SDK may print raw errors itself in this mode. Decline before even
	// loading the file, rather than globally changing other Azure clients.
	t.Setenv("AZURE_SDK_GO_LOGGING", "all")
	if err := hub.ValidateCredential(nil); err == nil || !strings.Contains(err.Error(), "disable raw Azure SDK logging") {
		t.Fatal("reader construction allowed raw SDK logging")
	}
}
