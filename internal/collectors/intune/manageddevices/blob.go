package manageddevices

// blob.go adds a blob TRANSPORT for the per-device twin (#135-F): the `Devices`
// Intune Azure Monitor diagnostic-settings category, read from Azure Storage.
// Like entra.risky_users (#135-C), this is NOT a source swap — intune.devices is
// a SnapshotCollector whose bounded fleet gauges come from a page-walk the blob
// inventory dump cannot reproduce as counts. So the polled collector keeps
// polling for its gauges, and the composition root suppresses only its per-device
// twin while this runs (keep-gauges/suppress-twin; RegisterBlobTwinOwner below).
//
// # The blob shape is NOT the Graph shape
//
// The `Devices` report uses PascalCase Intune-report field names AND different
// enum VALUES than the Graph managedDevice resource. Emitting the blob twin
// naively would silently diverge from the polled twin (a transport-dependent
// value split — the #142 class). So this maps each field into the managedDevice
// shape and NORMALIZES the values, then reuses deviceLogTwin so the two
// transports are byte-identical. Every mapping below is verified against BOTH
// live shapes captured 2026-07-18 (#135):
//
//	blob CompliantState "InGracePeriod"  -> managedDevice.ComplianceState "inGracePeriod" (canonicalized onto complianceBuckets' Graph keys)
//	blob OS "MacOS"/"IOS"                -> OperatingSystem "macOS"/"iOS"               (enum re-map; NOT a fold)
//	blob EncryptionStatusString "True"   -> IsEncrypted true                            (string -> bool)
//	blob LastContact (no timezone)       -> LastSyncDateTime (parsed as UTC)
//	blob DeviceId/UPN/SerialNumber/...   -> ID/UserPrincipalName/SerialNumber/...       (rename)
//
// # What is actually known about complianceState casing (#261)
//
// The blob spells it PascalCase (`Compliant`, `InGracePeriod` — live-measured
// 2026-07-18) and the Graph managedDevice enum is camelCase, so the two
// transports differ in casing for the two multi-word members and are
// indistinguishable for the five single-word ones. This file used to claim
// "polled is lowercase", which is only true of the single-word members and is
// what made the old strings.ToLower look correct: `InGracePeriod` lowercased to
// a spelling complianceBuckets does not contain, and bucketed to "other" on
// blob only. The repo's live Graph captures contain only compliant /
// noncompliant / unknown — all single-word — so a live capture does NOT
// establish the polled casing of inGracePeriod or configManager. The schema
// does: spec/graph-beta-snapshot.json's `microsoft.graph.complianceState`
// EnumType lists exactly complianceBuckets' seven members, camelCase
// [EDM snapshot, not prose docs]. canonicalComplianceState folds anyway,
// precisely so neither transport's casing has to be assumed correctly for the
// twin or the bucket to be right.
//
// The DeviceComplianceOrg category (threat level, management agents) is a
// separate concern, not folded here (#135). partnerReportedThreatState is absent
// from `Devices`, so the blob twin omits it (SetStr drops empties) — the polled
// twin still carries it when source is graph.

import (
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/blobpipeline"
	"github.com/rknightion/graph2otel/internal/collector"
	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	// blobDevicesCollector is this collector's stable config/self-obs key — a
	// second, log-only collector distinct from the polled "intune.devices", but
	// emitting the same intune.managed_device records.
	blobDevicesCollector = "intune.devices_blob"
	// blobDevicesContainer is the Devices diagnostic-settings category's fixed
	// container name (the category lowercased).
	blobDevicesContainer = "insights-logs-devices"
	// lastContactLayout parses the blob's LastContact, which has no timezone
	// suffix (e.g. "2026-07-17T23:55:14.00258"); a layout with no zone yields UTC.
	lastContactLayout = "2006-01-02T15:04:05.999999999"
)

// osNormalize maps the blob Devices OS enum onto the Graph managedDevice
// operatingSystem enum so the twin's operating_system value is identical across
// transports. Verified pairs (2026-07-18): blob MacOS/IOS/Windows vs polled
// macOS/iOS/Windows. Values not in the map pass through unchanged (Windows,
// Linux, Android are the same string in both).
//
// Audited under #261 and deliberately left exact-keyed: unlike CompliantState
// there is nothing case-mangling its input, both sides of every pair are live
// captures, and operatingSystem has no Graph enum to canonicalize onto — this
// map IS the only list, so folding it would still only cover what is written
// here. Its miss behavior is pass-through rather than a catch-all bucket, and
// the metric side folds independently (osBucketFor/hasPrefixFold), so an
// unexpected casing could at worst split the twin's raw attribute, never a
// gauge series.
var osNormalize = map[string]string{
	"MacOS": "macOS",
	"IOS":   "iOS",
}

type blobCollector struct {
	*blobpipeline.BlobCollector
}

// Profiles declares this collector's profile membership.
func (*blobCollector) Profiles() collector.ProfileSet { return collector.ProfileGraph }

func newBlobDevices(d collectors.BlobDeps) collector.SnapshotCollector {
	cfg := blobpipeline.ContainerConfig{
		Container:     blobDevicesContainer,
		Prefix:        blobPrefix(d.TenantID),
		Map:           mapBlobDevice,
		CollectorName: blobDevicesCollector,
	}
	return &blobCollector{blobpipeline.NewBlobCollector(blobDevicesCollector, d.BlobInterval(), d.TenantID, cfg, d.Source, d.Store, d.Logger)}
}

func blobPrefix(tenantID string) string { return "tenantId=" + tenantID + "/" }

// mapBlobDevice turns one Devices diagnostic-settings record into the
// intune.managed_device twin. It skips the per-batch Stats summary record (which
// carries no DeviceId), normalizes the blob fields into a managedDevice, and
// renders it through the SAME deviceLogTwin the polled path uses. Staleness is
// computed against the snapshot's own envelope time (deterministic — no clock),
// and the log timestamp binds to that same instant.
func mapBlobDevice(rec map[string]any) (telemetry.Event, bool) {
	props, ok := rec["properties"].(map[string]any)
	if !ok {
		return telemetry.Event{}, false
	}
	deviceID := collectors.Str(props, "DeviceId")
	if deviceID == "" {
		// The trailing {properties:{Stats:{RecordCount}}} batch-summary record,
		// or anything without a device — not a per-device row.
		return telemetry.Event{}, false
	}
	snapshotTime, ok := blobEnvelopeTime(rec)
	if !ok {
		return blobpipeline.UndatedRecord()
	}

	d := managedDevice{
		ID:                         deviceID,
		DeviceName:                 collectors.Str(props, "DeviceName"),
		SerialNumber:               collectors.Str(props, "SerialNumber"),
		UserPrincipalName:          collectors.Str(props, "UPN"),
		ComplianceState:            canonicalComplianceState(collectors.Str(props, "CompliantState")),
		OperatingSystem:            normalizeOS(collectors.Str(props, "OS")),
		OsVersion:                  collectors.Str(props, "OSVersion"),
		IsEncrypted:                strings.EqualFold(collectors.Str(props, "EncryptionStatusString"), "true"),
		Model:                      collectors.Str(props, "Model"),
		Manufacturer:               collectors.Str(props, "Manufacturer"),
		WifiMacAddress:             collectors.Str(props, "WifiMacAddress"),
		PartnerReportedThreatState: "", // not present in the Devices category
	}
	if lc := collectors.Str(props, "LastContact"); lc != "" {
		if t, err := time.Parse(lastContactLayout, lc); err == nil {
			d.LastSyncDateTime = &t
		}
	}
	// Blob-twin parity for the grace-expiry deadline (#193): the Devices category
	// carries it as `InGracePeriodUntil` (no-timezone, variable-fraction, same two
	// sentinels as the Graph field — live-measured 2026-07-19). Parse it into the
	// same managedDevice field; deviceLogTwin's graceExpiry drops the sentinels, so
	// both transports emit the identical attribute.
	if g := collectors.Str(props, "InGracePeriodUntil"); g != "" {
		if t, err := time.Parse(lastContactLayout, g); err == nil {
			d.ComplianceGracePeriodExpiration = &t
		}
	}

	compliance := complianceBucketFor(d.ComplianceState)
	stale := stalenessBucketFor(snapshotTime, d.LastSyncDateTime)
	ev := deviceLogTwin(d, compliance, stale)
	ev.Timestamp = snapshotTime
	return ev, true
}

// blobEnvelopeTime parses the record's top-level `time` (RFC3339, with Z), the
// instant the inventory snapshot was taken. Unparseable drops the record.
func blobEnvelopeTime(rec map[string]any) (time.Time, bool) {
	raw, _ := rec["time"].(string)
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func normalizeOS(blobOS string) string {
	if v, ok := osNormalize[blobOS]; ok {
		return v
	}
	return blobOS
}

func init() {
	collectors.RegisterBlob(newBlobDevices)
	collectors.RegisterBlobTwinOwner(eventManagedDevice, blobDevicesCollector)
}
