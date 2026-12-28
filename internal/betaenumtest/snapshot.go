// Package betaenumtest compares collector enum tables to the offline Graph beta snapshot.
package betaenumtest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

const Sentinel = "unknownFutureValue"

// Members returns the committed CSDL members of the named enum.
func Members(t *testing.T, root, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "spec", "graph-beta-snapshot.json"))
	if err != nil {
		t.Fatalf("read beta snapshot: %v", err)
	}
	var snapshot struct {
		Types map[string]struct {
			Kind    string   `json:"kind"`
			Members []string `json:"members"`
		} `json:"types"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode beta snapshot: %v", err)
	}
	enum := snapshot.Types[name]
	if enum.Kind != "EnumType" || len(enum.Members) == 0 {
		t.Fatalf("beta snapshot has no members for EnumType %q", name)
	}
	return enum.Members
}

// Check compares a collector's known members to CSDL and its documented wire-only members.
func Check(t *testing.T, root, name string, actual []string, exceptions map[string]string) {
	t.Helper()
	for _, problem := range discrepancies(Members(t, root, name), actual, exceptions) {
		t.Errorf("%s: %s", name, problem)
	}
}

func discrepancies(snapshot, actual []string, exceptions map[string]string) []string {
	var problems []string
	for _, value := range snapshot {
		if value != Sentinel && !slices.Contains(actual, value) {
			problems = append(problems, fmt.Sprintf("missing CSDL member %q", value))
		}
	}
	for _, value := range actual {
		_, excepted := exceptions[value]
		switch {
		case value == Sentinel:
			problems = append(problems, fmt.Sprintf("unexpected sentinel %q in collector", value))
		case !slices.Contains(snapshot, value) && !excepted:
			problems = append(problems, fmt.Sprintf("collector member %q is absent from CSDL", value))
		}
	}
	for value, reason := range exceptions {
		switch {
		case strings.TrimSpace(reason) == "":
			problems = append(problems, fmt.Sprintf("exception %q has no reason", value))
		case !slices.Contains(actual, value), slices.Contains(snapshot, value):
			problems = append(problems, fmt.Sprintf("exception %q is no longer needed", value))
		}
	}
	sort.Strings(problems)
	return problems
}
