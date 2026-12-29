package archtest

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/rknightion/graph2otel/internal/repotest"
)

func readReleaseYAML(t *testing.T, name string, out any) {
	t.Helper()
	root, err := repotest.Root()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
}

func TestReleaseAssetsCanBeReplaced(t *testing.T) {
	var config struct {
		Release struct {
			ReplaceExistingArtifacts bool `yaml:"replace_existing_artifacts"`
		}
	}
	readReleaseYAML(t, ".goreleaser.yaml", &config)
	if !config.Release.ReplaceExistingArtifacts {
		t.Fatal("release.replace_existing_artifacts must be true so a partial upload can be retried")
	}
}
