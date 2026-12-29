package archtest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func TestReleaseEdgeOnlyOnNonReleasePush(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			If string `yaml:"if"`
		}
	}
	readReleaseYAML(t, ".github/workflows/release-please.yml", &workflow)
	condition := strings.TrimSpace(workflow.Jobs["edge"].If)
	condition = strings.TrimSuffix(strings.TrimPrefix(condition, "${{"), "}}")
	clauses := strings.Split(condition, "&&")
	for i, clause := range clauses {
		clauses[i] = strings.Join(strings.Fields(clause), " ")
	}
	slices.Sort(clauses)
	want := []string{"github.event_name == 'push'", "needs.release-please.outputs.release_created != 'true'"}
	if !slices.Equal(clauses, want) {
		t.Fatalf("edge must run only on pushes that do not create a release; got if: %q", workflow.Jobs["edge"].If)
	}
}
