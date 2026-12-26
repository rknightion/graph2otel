package auditmap

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/rknightion/graph2otel/internal/collectors"
	"github.com/rknightion/graph2otel/internal/semconv"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

const (
	maxTeamsAuditRows      = 50
	maxTeamsAuditRowsBytes = 8 * 1024
)

// addTeamsAttrs projects the live-measured Audit.General fields (#665). Every
// key read here was seen on a live MicrosoftTeams record; nothing is taken
// from the schema documentation alone.
//
// Live-measured joins (2026-11-26, #665):
//   - MeetingParticipantDetail.MeetingDetailId equals the Id of the
//     MeetingDetail record for the same meeting (8 of 8 sampled pairs), so it
//     joins to that record's id attribute.
//   - CallParticipantDetail.CallId equals call_id on teams.call (2 of 2 calls
//     checked), so it is emitted under the same name.
//
// The other GUIDs stay opaque. AddOnGuid is a bare GUID on AppDeleted and
// "tab::<guid>" on TabAdded; it is not validated against Graph's Teams app
// catalog, so it is named for the field rather than as a Graph app id.
func addTeamsAttrs(attrs telemetry.Attrs, rec map[string]any) {
	// Only the measured Teams schema (type 25) has these fields; type 57 stays
	// on the generic envelope. WholeNum handles both JSON-decoded float64 and
	// integer Go map representations.
	rt, ok := WholeNum(rec, "RecordType")
	if !ok || rt != 25 || collectors.Str(rec, "Workload") != "MicrosoftTeams" {
		return
	}
	telemetry.SetStr(attrs, semconv.AttrTeamGuid, collectors.Str(rec, "TeamGuid"))
	telemetry.SetStr(attrs, semconv.AttrTeamName, collectors.Str(rec, "TeamName"))
	telemetry.SetStr(attrs, semconv.AttrChannelGuid, collectors.Str(rec, "ChannelGuid"))
	telemetry.SetStr(attrs, semconv.AttrChannelName, collectors.Str(rec, "ChannelName"))
	if members, ok := rec["Members"].([]any); ok {
		attrs[semconv.AttrTeamsMembersCount] = Itoa(int64(len(members)))
		setBoundedRows(attrs, semconv.AttrTeamsMembersJSON, semconv.AttrTeamsMembersTruncated, members, teamsMemberRow)
	}

	telemetry.SetStr(attrs, semconv.AttrTeamsCommunicationType, collectors.Str(rec, "CommunicationType"))
	addTeamsMeetingAttrs(attrs, rec)
	addTeamsAppAttrs(attrs, rec)
	addTeamsParticipantInfo(attrs, collectors.Nested(rec, "ParticipantInfo"))
	telemetry.SetStr(attrs, semconv.AttrTeamsDeviceId, collectors.Str(rec, "DeviceId"))
	telemetry.SetStr(attrs, semconv.AttrTeamsDeviceInformation, collectors.Str(rec, "DeviceInformation"))
}

// addTeamsMeetingAttrs covers MeetingDetail, MeetingParticipantDetail and
// CallParticipantDetail. The record's CreationTime is when the audit record
// was written, hours after the meeting on the live sample, so the meeting and
// join times are emitted separately.
func addTeamsMeetingAttrs(attrs telemetry.Attrs, rec map[string]any) {
	telemetry.SetStr(attrs, semconv.AttrTeamsMeetingDetailId, collectors.Str(rec, "MeetingDetailId"))
	telemetry.SetStr(attrs, semconv.AttrCallId, collectors.Str(rec, "CallId"))
	setWireTime(attrs, semconv.AttrTeamsJoinTime, rec, "JoinTime")
	setWireTime(attrs, semconv.AttrTeamsLeaveTime, rec, "LeaveTime")
	setWireTime(attrs, semconv.AttrTeamsMeetingStartTime, rec, "StartTime")
	setWireTime(attrs, semconv.AttrTeamsMeetingEndTime, rec, "EndTime")
	if v, ok := rec["IsJoinedFromLobby"].(bool); ok {
		telemetry.SetBool(attrs, semconv.AttrTeamsJoinedFromLobby, v)
	}
	// MeetingURL is served without a scheme. It is kept as served.
	telemetry.SetStr(attrs, semconv.AttrTeamsMeetingUrl, collectors.Str(rec, "MeetingURL"))
	telemetry.SetStr(attrs, semconv.AttrTeamsCommunicationSubType, collectors.Str(rec, "CommunicationSubType"))
	telemetry.SetStr(attrs, semconv.AttrTeamsModalities, collectors.Str(rec, "Modalities"))
	telemetry.SetStr(attrs, semconv.AttrTeamsProviderTypes, collectors.Str(rec, "ProviderTypes"))
	if org := collectors.Nested(rec, "Organizer"); org != nil {
		telemetry.SetStr(attrs, semconv.AttrTeamsOrganizerObjectId, collectors.Str(org, "UserObjectId"))
		telemetry.SetStr(attrs, semconv.AttrTeamsOrganizerOrganizationId, collectors.Str(org, "OrganizationId"))
	}
	if attendees, ok := rec["Attendees"].([]any); ok {
		attrs[semconv.AttrTeamsAttendeesCount] = Itoa(int64(len(attendees)))
		setBoundedRows(attrs, semconv.AttrTeamsAttendeesJSON, semconv.AttrTeamsAttendeesTruncated, attendees, teamsAttendeeRow)
	}

	// ExtraProperties is a Key/Value list, unlike ExtendedProperties'
	// Name/Value. Only the three keys seen live are read.
	extra, _ := rec["ExtraProperties"].([]any)
	for _, e := range extra {
		p, ok := e.(map[string]any)
		if !ok {
			continue
		}
		v := collectors.Str(p, "Value")
		switch collectors.Str(p, "Key") {
		case "UserAgent":
			telemetry.SetStr(attrs, semconv.AttrUserAgent, v)
		case "UsersInvitedDuringMeeting":
			setWireBool(attrs, semconv.AttrTeamsUsersInvitedDuringMeeting, v)
		case "RTMPInEnabled":
			setWireBool(attrs, semconv.AttrTeamsRtmpInEnabled, v)
		}
	}
}

// addTeamsAppAttrs covers AppDeleted and TabAdded. AddOnType is an
// unnamed wire number: no live sample pins its names.
func addTeamsAppAttrs(attrs telemetry.Attrs, rec map[string]any) {
	telemetry.SetStr(attrs, semconv.AttrTeamsAddonId, collectors.Str(rec, "AddOnGuid"))
	if n, ok := WholeNum(rec, "AddOnType"); ok {
		attrs[semconv.AttrTeamsAddonTypeId] = Itoa(n)
	}
	telemetry.SetStr(attrs, semconv.AttrTeamsAddonName, collectors.Str(rec, "AddOnName"))
	telemetry.SetStr(attrs, semconv.AttrTeamsTabType, collectors.Str(rec, "TabType"))
}

// addTeamsParticipantInfo maps the external-participation summary. The flags
// are emitted only when present, so an absent flag never reads as false.
func addTeamsParticipantInfo(attrs telemetry.Attrs, info map[string]any) {
	if info == nil {
		return
	}
	for key, attr := range map[string]string{
		"HasForeignTenantUsers":   semconv.AttrTeamsHasForeignTenantUsers,
		"HasGuestUsers":           semconv.AttrTeamsHasGuestUsers,
		"HasOtherGuestUsers":      semconv.AttrTeamsHasOtherGuestUsers,
		"HasUnauthenticatedUsers": semconv.AttrTeamsHasUnauthenticatedUsers,
	} {
		if v, ok := info[key].(bool); ok {
			telemetry.SetBool(attrs, attr, v)
		}
	}
	telemetry.SetStrs(attrs, semconv.AttrTeamsParticipatingTenantIds, stringsOf(info, "ParticipatingTenantIds"))
	// ParticipatingDomains and ParticipatingSIPDomains were empty on every
	// live record, so their element shape is unmeasured and they are not read.
}

// setWireTime emits a zone-less UTC wire time as RFC 3339 UTC, the same way
// CreationTime is read. An unparseable value is omitted rather than guessed,
// and so is the .NET zero date (year one, with or without a zone or fraction):
// it means unset, as on teams/phonewindow and the other Graph collectors.
func setWireTime(attrs telemetry.Attrs, attr string, rec map[string]any, key string) {
	t, ok := ParseWireTime(collectors.Str(rec, key))
	if !ok || t.Year() <= 1 {
		return
	}
	attrs[attr] = t.UTC().Format(time.RFC3339Nano)
}

// setWireBool reads the "True"/"False" strings ExtraProperties carries.
func setWireBool(attrs telemetry.Attrs, attr, raw string) {
	if v, err := strconv.ParseBool(raw); err == nil {
		telemetry.SetBool(attrs, attr, v)
	}
}

// A JSON array keeps each row's fields together even when some are missing.
// Only observed keys are copied. Role is the wire number, not an inferred role
// name; a pointer keeps a present zero distinct from an absent or invalid role.
type teamsAuditMember struct {
	DisplayName    string   `json:"display_name,omitempty"`
	OrganizationID string   `json:"organization_id,omitempty"`
	Role           *float64 `json:"role,omitempty"`
	UPN            string   `json:"upn,omitempty"`
}

func teamsMemberRow(m map[string]any) (any, bool) {
	member := teamsAuditMember{
		DisplayName:    collectors.Str(m, "DisplayName"),
		OrganizationID: collectors.Str(m, "OrganizationId"),
		Role:           wholeNumber(m, "Role"),
		UPN:            collectors.Str(m, "UPN"),
	}
	return member, member != (teamsAuditMember{})
}

// teamsAuditAttendee holds the union of attendee keys seen live: a tenant
// user on a meeting, a bot invited into one (with InviterInfo), and a PSTN or
// Teams party to a call. A PSTN attendee's DisplayName is its phone number.
type teamsAuditAttendee struct {
	DisplayName    string             `json:"display_name,omitempty"`
	OrganizationID string             `json:"organization_id,omitempty"`
	RecipientType  string             `json:"recipient_type,omitempty"`
	UserObjectID   string             `json:"user_object_id,omitempty"`
	Role           *float64           `json:"role,omitempty"`
	UPN            string             `json:"upn,omitempty"`
	IsAADGuest     *bool              `json:"is_aad_guest,omitempty"`
	IsOrganizer    *bool              `json:"is_organizer,omitempty"`
	ProviderType   string             `json:"provider_type,omitempty"`
	UserIDType     string             `json:"user_id_type,omitempty"`
	Inviter        *teamsAuditInviter `json:"inviter,omitempty"`
}

// teamsAuditInviter keeps InviteTime as served, like the rest of the row.
type teamsAuditInviter struct {
	InviteTime     string `json:"invite_time,omitempty"`
	OrganizationID string `json:"organization_id,omitempty"`
	UserType       string `json:"user_type,omitempty"`
	DisplayName    string `json:"display_name,omitempty"`
	UPN            string `json:"upn,omitempty"`
	UserIdentifier string `json:"user_identifier,omitempty"`
}

func teamsAttendeeRow(m map[string]any) (any, bool) {
	a := teamsAuditAttendee{
		DisplayName:    collectors.Str(m, "DisplayName"),
		OrganizationID: collectors.Str(m, "OrganizationId"),
		RecipientType:  collectors.Str(m, "RecipientType"),
		UserObjectID:   collectors.Str(m, "UserObjectId"),
		Role:           wholeNumber(m, "Role"),
		UPN:            collectors.Str(m, "UPN"),
		IsAADGuest:     boolPtr(m, "IsAADGuest"),
		IsOrganizer:    boolPtr(m, "IsOrganizer"),
		ProviderType:   collectors.Str(m, "ProviderType"),
		UserIDType:     collectors.Str(m, "UserIdType"),
	}
	if inv := collectors.Nested(m, "InviterInfo"); inv != nil {
		i := teamsAuditInviter{
			InviteTime:     collectors.Str(inv, "InviteTime"),
			OrganizationID: collectors.Str(inv, "OrganizationId"),
			UserType:       collectors.Str(inv, "UserType"),
			DisplayName:    collectors.Str(inv, "DisplayName"),
			UPN:            collectors.Str(inv, "UPN"),
			UserIdentifier: collectors.Str(inv, "UserIdentifier"),
		}
		if i != (teamsAuditInviter{}) {
			a.Inviter = &i
		}
	}
	return a, a != (teamsAuditAttendee{})
}

func wholeNumber(m map[string]any, key string) *float64 {
	switch v := m[key].(type) {
	case float64:
		if math.Trunc(v) == v {
			return &v
		}
	case int:
		f := float64(v)
		return &f
	case int64:
		f := float64(v)
		return &f
	}
	return nil
}

func boolPtr(m map[string]any, key string) *bool {
	if v, ok := m[key].(bool); ok {
		return &v
	}
	return nil
}

// setBoundedRows writes rows as one JSON array attribute. It bounds both the
// number of source entries examined and the bytes emitted, and keeps whole
// row objects in wire order, never a partial JSON value. The caller emits the
// wire count separately, so a truncated list still says how many there were.
func setBoundedRows(attrs telemetry.Attrs, key, truncatedKey string, rows []any, row func(map[string]any) (any, bool)) {
	truncated := len(rows) > maxTeamsAuditRows
	var list strings.Builder
	for _, r := range rows[:min(len(rows), maxTeamsAuditRows)] {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		value, ok := row(m)
		if !ok {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			continue
		}
		// Include the delimiters in the budget check.
		if list.Len()+len(encoded)+2 > maxTeamsAuditRowsBytes {
			truncated = true
			break
		}
		if list.Len() == 0 {
			list.WriteByte('[')
		} else {
			list.WriteByte(',')
		}
		list.Write(encoded)
	}
	if list.Len() > 0 {
		list.WriteByte(']')
		telemetry.SetStr(attrs, key, list.String())
	}
	if truncated {
		telemetry.SetBool(attrs, truncatedKey, true)
	}
}
