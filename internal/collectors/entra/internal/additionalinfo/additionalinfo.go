// Package additionalinfo decodes the additionalInfo field shared by Entra risk detections.
package additionalinfo

import (
	"encoding/json"
	"strings"
)

// Pairs holds the decoded Key and Value strings from additionalInfo.
type Pairs map[string]string

// Decode reads the JSON-encoded array of {"Key","Value"} pairs found inside
// additionalInfo's string value [live-measured 2026-07-17, #142]. An absent,
// non-string or malformed field returns nil so the rest of the detection can
// still be emitted. The first occurrence of a key wins, even with a null or
// empty value.
func Decode(value any) Pairs {
	raw, _ := value.(string)
	if raw == "" {
		return nil
	}

	var pairs []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	}
	if err := json.Unmarshal([]byte(raw), &pairs); err != nil {
		return nil
	}

	out := make(Pairs, len(pairs))
	for _, p := range pairs {
		if _, dup := out[p.Key]; !dup {
			out[p.Key] = p.Value
		}
	}
	return out
}

// MitreTechniques returns the technique IDs in wire order, or nil if absent.
func (p Pairs) MitreTechniques() []string {
	var out []string
	for t := range strings.SplitSeq(p["mitreTechniques"], ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}
