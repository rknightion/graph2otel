package betaenumtest

import (
	"slices"
	"testing"
)

func TestDiscrepancies(t *testing.T) {
	snapshot := []string{"present", "missing", Sentinel}
	actual := []string{"present", "stale", "wireOnly", "unexplained", Sentinel}
	exceptions := map[string]string{
		"wireOnly":    "observed on the wire",
		"unexplained": " ",
		"present":     "no longer absent from CSDL",
		"unused":      "no longer in the collector",
	}
	want := []string{
		`collector member "stale" is absent from CSDL`,
		`exception "present" is no longer needed`,
		`exception "unexplained" has no reason`,
		`exception "unused" is no longer needed`,
		`missing CSDL member "missing"`,
		`unexpected sentinel "unknownFutureValue" in collector`,
	}
	if got := discrepancies(snapshot, actual, exceptions); !slices.Equal(got, want) {
		t.Errorf("discrepancies = %q, want %q", got, want)
	}
}
