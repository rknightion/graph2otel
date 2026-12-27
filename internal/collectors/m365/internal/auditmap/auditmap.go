// Package auditmap maps Microsoft 365 classic O365 Management Activity audit
// records into OTLP log attributes, severity, and summary bodies.
//
// Both m365.activity (O365 Management Activity API) and m365.unified_audit
// (Graph security auditLog queries) emit the same m365.audit signal from the
// same classic schema — served at the top level by m365.activity and nested
// under auditData by m365.unified_audit. Sharing one mapper keeps classic,
// Teams, DLP, and quarantine attributes synchronized across both transports.
package auditmap

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// EventName is the OTLP LogRecord EventName shared by both m365.audit
// transports so downstream consumers can correlate and dedupe them by id.
const EventName = "m365.audit"

// creationTimeLayouts are the layouts tried, in order, against CreationTime
// and Teams wire timestamps.
//
// CreationTime is documented UTC but arrives with no zone and no Z
// ("2015-06-29T20:03:19"). RFC3339Nano is tried first so an offset or Z is
// honored if present, followed by the zone-less UTC layout with optional
// fractional seconds.
var creationTimeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05.999999999",
}

// ParseWireTime parses a classic O365 audit timestamp string in UTC.
func ParseWireTime(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range creationTimeLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Body builds a short human-readable summary line for an m365.audit record.
//
// userID is the classic UserId (the query API's userPrincipalName), which is
// not always UPN-shaped.
func Body(operation, service, userID string) string {
	who := userID
	if who == "" {
		who = "unknown principal"
	}
	if operation == "" {
		operation = "activity"
	}
	if service == "" {
		return fmt.Sprintf("%s by %s", operation, who)
	}
	return fmt.Sprintf("%s by %s [%s]", operation, who, service)
}

// Severity classifies a classic ResultStatus string onto OTLP log severity.
// The vocabulary spans both "Failed" (classic) and "Failure" (Entra).
func Severity(resultStatus string) telemetry.Severity {
	if resultStatus == "Failed" || resultStatus == "Failure" {
		return telemetry.SeverityWarn
	}
	return telemetry.SeverityInfo
}

// MapClassicAttrs projects the classic O365 audit schema fields onto attrs.
//
// Callers supply the top-level classic record (m365.activity) or the nested
// auditData object (m365.unified_audit) after mapping their transport-specific
// envelope fields (id, operation, service, record_type, user_type, user_key,
// user_id, object_id).
func MapClassicAttrs(attrs telemetry.Attrs, rec map[string]any) {
	if rec == nil {
		return
	}
	telemetry.SetStr(attrs, semconv.AttrWorkload, collectors.Str(rec, "Workload"))
	telemetry.SetStr(attrs, semconv.AttrResultStatus, collectors.Str(rec, "ResultStatus"))
	telemetry.SetStr(attrs, semconv.AttrClientIp, collectors.Str(rec, "ClientIP"))
	telemetry.SetStr(attrs, semconv.AttrOrganizationId, collectors.Str(rec, "OrganizationId"))

	if n, present := Num(rec, "Version"); present {
		attrs[semconv.AttrVersion] = Itoa(n)
	}
	if n, present := Num(rec, "AzureActiveDirectoryEventType"); present {
		attrs[semconv.AttrAzureAdEventType] = Itoa(n)
	}

	// SECURITY: names only, never OldValue/NewValue — those can carry
	// credentials and certificates.
	telemetry.SetStrs(attrs, semconv.AttrModifiedPropertyNames, namesOf(rec, "ModifiedProperties", "Name"))
	extNames, extValues := extendedProperties(rec)
	setJSONStrs(attrs, semconv.AttrExtendedPropertyNames, extNames)
	setJSONStrs(attrs, semconv.AttrExtendedPropertyValues, extValues)
	telemetry.SetStrs(attrs, semconv.AttrActorIds, namesOf(rec, "Actor", "ID"))

	// Quarantine audit payload (#233).
	telemetry.SetStr(attrs, semconv.AttrNetworkMessageId, collectors.Str(rec, "NetworkMessageId"))
	telemetry.SetStr(attrs, semconv.AttrReleaseTo, collectors.Str(rec, "ReleaseTo"))
	setFloatNum(attrs, semconv.AttrRequestType, rec, "RequestType")

	// DLP.All classification metadata (#370), keyed structurally off
	// PolicyDetails rather than Operation spelling, with DetectedValues excluded.
	addDLPAttrs(attrs, rec)
	addTeamsAttrs(attrs, rec)
}

func setFloatNum(attrs telemetry.Attrs, key string, m map[string]any, srcKey string) {
	switch v := m[srcKey].(type) {
	case float64:
		attrs[key] = v
	case int:
		attrs[key] = float64(v)
	case int64:
		attrs[key] = float64(v)
	}
}

// addDLPAttrs adds the classification metadata of a DLP rule match, and
// NEVER the matched content in DetectedValues.
func addDLPAttrs(attrs telemetry.Attrs, rec map[string]any) {
	policies, ok := rec["PolicyDetails"].([]any)
	if !ok || len(policies) == 0 {
		return
	}

	var policyNames, policyIDs, ruleNames, ruleModes, actions []string
	var sitNames, sitIDs, confidences, counts []string
	var location string
	truncated := false
	sawTruncatedFlag := false

	for _, p := range policies {
		pd, ok := p.(map[string]any)
		if !ok {
			continue
		}
		policyNames, policyIDs = appendPolicyPair(
			policyNames,
			policyIDs,
			collectors.Str(pd, "PolicyName"),
			collectors.Str(pd, "PolicyId"),
		)

		rules, ok := pd["Rules"].([]any)
		if !ok {
			continue
		}
		for _, r := range rules {
			ru, ok := r.(map[string]any)
			if !ok {
				continue
			}
			ruleNames = appendNonEmpty(ruleNames, collectors.Str(ru, "RuleName"))
			ruleModes = appendNonEmpty(ruleModes, collectors.Str(ru, "RuleMode"))
			if sev := collectors.Str(ru, "Severity"); sev != "" {
				telemetry.SetStr(attrs, semconv.AttrSeverity, sev)
			}
			if as, ok := ru["Actions"].([]any); ok {
				for _, a := range as {
					if v, ok := a.(string); ok {
						actions = appendNonEmpty(actions, v)
					}
				}
			}

			cm, ok := ru["ConditionsMatched"].(map[string]any)
			if !ok {
				continue
			}
			sis, ok := cm["SensitiveInformation"].([]any)
			if !ok {
				continue
			}
			for _, s := range sis {
				si, ok := s.(map[string]any)
				if !ok {
					continue
				}
				sitName := collectors.Str(si, "SensitiveInformationTypeName")
				sitID := collectors.Str(si, "SensitiveType")
				conf := numString(si, "Confidence")
				count := numString(si, "Count")
				if sitName != "" || sitID != "" || conf != "" || count != "" {
					sitNames = append(sitNames, sitName)
					sitIDs = append(sitIDs, sitID)
					confidences = append(confidences, conf)
					counts = append(counts, count)
				}
				if location == "" {
					location = collectors.Str(si, "Location")
				}
				// ResultsTruncated is the ONLY field read out of
				// SensitiveInformationDetections.
				if det, ok := si["SensitiveInformationDetections"].(map[string]any); ok {
					if v, ok := det["ResultsTruncated"].(bool); ok {
						sawTruncatedFlag = true
						truncated = truncated || v
					}
				}
			}
		}
	}

	setJSONStrs(attrs, semconv.AttrDlpPolicyNames, policyNames)
	setJSONStrs(attrs, semconv.AttrDlpPolicyIds, policyIDs)
	telemetry.SetStrs(attrs, semconv.AttrDlpRuleNames, ruleNames)
	telemetry.SetStrs(attrs, semconv.AttrDlpRuleModes, ruleModes)
	telemetry.SetStrs(attrs, semconv.AttrDlpActions, actions)
	setJSONStrs(attrs, semconv.AttrDlpSensitiveTypeNames, sitNames)
	setJSONStrs(attrs, semconv.AttrDlpSensitiveTypeIds, sitIDs)
	setJSONStrs(attrs, semconv.AttrDlpMatchConfidences, confidences)
	setJSONStrs(attrs, semconv.AttrDlpMatchCounts, counts)
	telemetry.SetStr(attrs, semconv.AttrDlpMatchLocation, location)
	if sawTruncatedFlag {
		telemetry.SetBool(attrs, semconv.AttrDlpResultsTruncated, truncated)
	}

	telemetry.SetStr(attrs, semconv.AttrDlpEvaluationSource, collectors.Str(rec, "EvaluationSource"))
	telemetry.SetStr(attrs, semconv.AttrIncidentId, collectors.Str(rec, "IncidentId"))
	if v, ok := rec["SensitiveInfoDetectionIsIncluded"].(bool); ok {
		telemetry.SetBool(attrs, semconv.AttrDlpDetectionIncluded, v)
	}

	addDLPItemMetadata(attrs, collectors.Nested(rec, "SharePointMetaData"), collectors.Nested(rec, "ExchangeMetaData"))
}

func addDLPItemMetadata(attrs telemetry.Attrs, sp, ex map[string]any) {
	for _, m := range []map[string]any{sp, ex} {
		if m == nil {
			continue
		}
		telemetry.SetStr(attrs, semconv.AttrMailFrom, collectors.Str(m, "From"))
		if v, present := Num(m, "FileSize"); present {
			attrs[semconv.AttrFileSizeBytes] = v
		}
		if v, ok := m["IsViewableByExternalUsers"].(bool); ok {
			telemetry.SetBool(attrs, semconv.AttrIsViewableByExternalUsers, v)
		}
		telemetry.SetStrs(attrs, semconv.AttrSensitivityLabelNames, stringsOf(m, "SensitivityLabelNames"))
	}
	if sp != nil {
		telemetry.SetStr(attrs, semconv.AttrFileName, collectors.Str(sp, "FileName"))
		telemetry.SetStr(attrs, semconv.AttrFilePathUrl, collectors.Str(sp, "FilePathUrl"))
		telemetry.SetStr(attrs, semconv.AttrFileOwner, collectors.Str(sp, "FileOwner"))
		telemetry.SetStr(attrs, semconv.AttrSiteCollectionUrl, collectors.Str(sp, "SiteCollectionUrl"))
	}
	if ex != nil {
		telemetry.SetStr(attrs, semconv.AttrSubject, collectors.Str(ex, "Subject"))
		telemetry.SetStrs(attrs, semconv.AttrMailTo, stringsOf(ex, "To"))
		telemetry.SetStrs(attrs, semconv.AttrMailCc, stringsOf(ex, "CC"))
		telemetry.SetStrs(attrs, semconv.AttrMailBcc, stringsOf(ex, "BCC"))
		if v, present := Num(ex, "RecipientCount"); present {
			attrs[semconv.AttrRecipientCount] = v
		}
	}
}

// appendPolicyPair appends (name, id) to parallel policy slices in lockstep,
// skipping entries where both are empty and deduplicating identical pairs so
// names[i] always describes ids[i] (#1203).
func appendPolicyPair(names, ids []string, name, id string) ([]string, []string) {
	if name == "" && id == "" {
		return names, ids
	}
	for i := range names {
		if names[i] == name && ids[i] == id {
			return names, ids
		}
	}
	return append(names, name), append(ids, id)
}

func appendNonEmpty(dst []string, v string) []string {
	if v == "" {
		return dst
	}
	for _, existing := range dst {
		if existing == v {
			return dst
		}
	}
	return append(dst, v)
}

func numString(m map[string]any, key string) string {
	if v, present := Num(m, key); present {
		return Itoa(v)
	}
	return ""
}

func stringsOf(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Num coerces a JSON number field to int64, tolerating float64, int, int64,
// json.Number, and base-10 strings.
func Num(m map[string]any, key string) (int64, bool) {
	switch v := m[key].(type) {
	case float64:
		return int64(v), true
	case int:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// WholeNum coerces a JSON number field to int64 like Num, rejecting fractional
// float64 values so e.g. 25.5 never matches integer enum ID 25.
func WholeNum(m map[string]any, key string) (int64, bool) {
	if raw, floating := m[key].(float64); floating && math.Trunc(raw) != raw {
		return 0, false
	}
	return Num(m, key)
}

// namesOf extracts non-empty string field `field` from every object in the
// array at m[key]. This is the only way ModifiedProperties is read,
// structurally preventing OldValue/NewValue from reaching an attribute.
func namesOf(m map[string]any, key, field string) []string {
	arr, ok := m[key].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		obj, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if v := collectors.Str(obj, field); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// extendedProperties extracts parallel Name and Value slices from
// m["ExtendedProperties"] in lockstep so names[i] always describes values[i].
// Entries where both Name and Value are empty (or missing/non-string) and
// non-map entries are skipped; entries with at least one non-empty side keep
// both slices at the same length, preserving "" in the empty position.
func extendedProperties(m map[string]any) (names, values []string) {
	arr, ok := m["ExtendedProperties"].([]any)
	if !ok {
		return nil, nil
	}
	for _, e := range arr {
		obj, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name := collectors.Str(obj, "Name")
		val := collectors.Str(obj, "Value")
		if name == "" && val == "" {
			continue
		}
		names = append(names, name)
		values = append(values, val)
	}
	return names, values
}

// setJSONStrs encodes a non-empty []string as a JSON string array attribute so
// embedded commas, quotes, backslashes, and empty positions survive OTLP/Loki
// string export without ambiguity (#1197, #1203). Empty slices omit the attribute.
func setJSONStrs(attrs telemetry.Attrs, key string, vals []string) {
	if len(vals) == 0 {
		return
	}
	encoded, err := json.Marshal(vals)
	if err != nil {
		return
	}
	attrs[key] = string(encoded)
}

// Itoa renders an enum/scalar int as a base-10 string for Loki structured
// metadata.
func Itoa(n int64) string { return strconv.FormatInt(n, 10) }
