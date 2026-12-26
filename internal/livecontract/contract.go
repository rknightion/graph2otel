// Package livecontract is the read-only live API contract layer (#562, #906).
//
// It holds the part of the live suite that needs no credentials: the manifest of
// Microsoft Graph v1.0 and beta endpoints the collectors depend on, the response
// fields their mappers read, the explicit exclusion list for the remaining beta
// surface in spec/graph-beta-surface.json, and the checker that compares a
// response body with that manifest. The network half is live_test.go behind the
// live build tag.
//
// Keeping the checker untagged is what lets just check prove it: a broken shape
// assumption fails TestCheckShape on every push, while the tagged suite proves the
// same assumptions against the real tenant on a schedule.
//
// Three outcomes are kept apart on purpose:
//
//   - OutcomeMisconfigured: the request was refused (401/403) or could not be
//     authenticated. The credentials or scopes are wrong; the API said nothing about
//     shape. Never reported as a pass.
//   - OutcomeEmpty: the call succeeded and the collection is empty. The tenant has no
//     such resource, so no shape can be checked. Reported, never a failure.
//   - OutcomeChecked: at least one item was compared with the manifest.
//
// Anything else (a 4xx/5xx other than 401/403, undecodable JSON, a missing or
// mistyped field) is an error: that is the drift this layer exists to catch.
package livecontract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/rknightion/graph2otel/internal/graphclient"
)

// graphHost is the Microsoft Graph origin shared by v1.0 and beta roots.
// BetaBaseURL is composed from graphHost + "/beta" so collectordoc's AST
// string-literal scan for beta-consuming collector packages does not mistake
// this contract manifest for a collector.
const graphHost = "https://graph.microsoft.com"

// BaseURL is the Graph v1.0 root v1.0 manifest paths hang off.
const BaseURL = graphHost + "/v1.0"

// BetaBaseURL is the Graph beta root beta manifest paths hang off.
const BetaBaseURL = graphHost + "/beta"

// Kind is the JSON type a mapper expects for a field.
type Kind string

// The JSON kinds a field can be.
const (
	String Kind = "string"
	Number Kind = "number"
	Bool   Kind = "bool"
	Object Kind = "object"
	Array  Kind = "array"
)

// Field is one response property a mapper reads. Nullable fields may be JSON null;
// every field must still be present, because the manifest queries use $select (or
// the endpoint always serializes the property) and a vanished key is drift.
type Field struct {
	Name     string
	Kind     Kind
	Nullable bool
}

// Endpoint is one read-only GET the collectors depend on.
type Endpoint struct {
	// ID is a stable name for test output.
	ID string
	// Path is relative to BaseURL (or BetaBaseURL when Beta is true) and
	// includes any query string.
	Path string
	// Beta selects BetaBaseURL instead of BaseURL.
	Beta bool
	// Headers are sent in addition to the bearer token.
	Headers map[string]string
	// Fields are checked on every returned item (the first MaxItems, or the
	// top-level object when Single is true).
	Fields []Field
	// Count marks a bare-integer $count endpoint: there is no collection to check.
	Count bool
	// Single marks a single-object endpoint (e.g. a singleton) whose JSON body
	// is checked directly against Fields rather than unwrapping a "value" array.
	Single bool
	// UsedBy names the collectors that rely on the endpoint, for failure messages.
	UsedBy string
}

// RequestURL returns the full request URL for this endpoint.
func (ep Endpoint) RequestURL() string {
	if ep.Beta {
		return BetaBaseURL + ep.Path
	}
	return BaseURL + ep.Path
}

// SurfacePath returns Path without any query string, matching the operation
// path format in spec/graph-beta-surface.json.
func (ep Endpoint) SurfacePath() string {
	path, _, _ := strings.Cut(ep.Path, "?")
	return path
}

// ExcludedOperation records one operation from spec/graph-beta-surface.json
// that Manifest() intentionally does not probe, and why.
type ExcludedOperation struct {
	Path   string
	Reason string
}

// MaxItems bounds how many items per endpoint are compared. The queries below
// already request one page of at most a few items.
const MaxItems = 5

// Outcome classifies a probe result.
type Outcome string

// The probe outcomes; see the package comment.
const (
	OutcomeChecked       Outcome = "checked"
	OutcomeEmpty         Outcome = "empty"
	OutcomeMisconfigured Outcome = "misconfigured"
)

func signInQuery(eventType string) string {
	q := neturl.Values{}
	q.Set("$filter", fmt.Sprintf("signInEventTypes/any(t: t eq '%s')", eventType))
	q.Set("$orderby", "createdDateTime asc")
	q.Set("$top", "3")
	return q.Encode()
}

// Manifest is the representative read-only set. Every field below is one a mapper
// reads today; the collector named in UsedBy is where to look when one drifts.
func Manifest() []Endpoint {
	// The same headers collectors.Count sends: a $count segment is text/plain.
	count := map[string]string{"ConsistencyLevel": "eventual", "Accept": "text/plain"}
	// The same Prefer header collectors.GetAllValues / WalkValues sends.
	maxPageSize := map[string]string{"Prefer": "odata.maxpagesize=999"}

	signInBaseFields := []Field{
		{"id", String, false},
		{"createdDateTime", String, false},
		{"correlationId", String, true},
		{"appId", String, true},
		{"appDisplayName", String, true},
		{"resourceDisplayName", String, true},
		{"resourceId", String, true},
		{"ipAddress", String, true},
		{"clientAppUsed", String, true},
		{"conditionalAccessStatus", String, true},
		{"riskLevelDuringSignIn", String, true},
		{"riskState", String, true},
		{"location", Object, true},
		{"status", Object, false},
	}
	interactiveSignInFields := append(append([]Field{}, signInBaseFields...),
		Field{"userPrincipalName", String, true},
		Field{"userId", String, true},
	)
	// Beta filtered streams also return signInEventTypes; the v1.0 default
	// interactive collection omits it entirely.
	userSignInFields := append(append([]Field{}, interactiveSignInFields...),
		Field{"signInEventTypes", Array, false},
	)
	workloadSignInFields := append(append([]Field{}, signInBaseFields...),
		Field{"signInEventTypes", Array, false},
		Field{"servicePrincipalId", String, true},
		Field{"servicePrincipalName", String, true},
	)

	return []Endpoint{
		{
			ID: "organization", Path: "/organization", UsedBy: "entra.organization, entra.syncerrors",
			Fields: []Field{
				{"id", String, false},
				{"tenantType", String, true},
				{"createdDateTime", String, true},
				{"onPremisesSyncEnabled", Bool, true},
				{"verifiedDomains", Array, false},
			},
		},
		{
			ID: "subscribedSkus", Path: "/subscribedSkus", UsedBy: "entra.licensing",
			Fields: []Field{
				{"id", String, false},
				{"skuPartNumber", String, false},
				{"consumedUnits", Number, false},
				{"capabilityStatus", String, false},
				{"prepaidUnits", Object, false},
			},
		},
		{
			ID: "conditionalAccessPolicies", Path: "/identity/conditionalAccess/policies?$top=5", UsedBy: "entra.conditional_access",
			Fields: []Field{
				{"id", String, false},
				{"displayName", String, false},
				{"state", String, false},
				{"conditions", Object, false},
				{"grantControls", Object, true},
			},
		},
		{
			ID: "namedLocations", Path: "/identity/conditionalAccess/namedLocations?$top=5", UsedBy: "entra.conditional_access",
			Fields: []Field{
				{"id", String, false},
				{"displayName", String, false},
				{"@odata.type", String, false},
			},
		},
		{
			ID:     "managedDevices",
			Path:   "/deviceManagement/managedDevices?$top=5&$select=id,complianceState,operatingSystem,isEncrypted,lastSyncDateTime,deviceName,serialNumber,userPrincipalName,osVersion,model,manufacturer,wiFiMacAddress,partnerReportedThreatState,complianceGracePeriodExpirationDateTime",
			UsedBy: "intune.devices",
			Fields: []Field{
				{"id", String, false},
				{"deviceName", String, true},
				{"complianceState", String, false},
				{"operatingSystem", String, false},
				{"isEncrypted", Bool, false},
				{"lastSyncDateTime", String, true},
				{"serialNumber", String, true},
				{"userPrincipalName", String, true},
				{"osVersion", String, true},
				{"model", String, true},
				{"manufacturer", String, true},
				{"wiFiMacAddress", String, true},
				{"partnerReportedThreatState", String, false},
				{"complianceGracePeriodExpirationDateTime", String, true},
			},
		},
		{
			ID: "directoryAudits", Path: "/auditLogs/directoryAudits?$top=3", UsedBy: "entra.directory_audits",
			Fields: []Field{
				{"id", String, false},
				{"activityDateTime", String, false},
				{"activityDisplayName", String, false},
				{"loggedByService", String, true},
				{"correlationId", String, true},
			},
		},
		{
			ID: "signIns", Path: "/auditLogs/signIns?$top=3", UsedBy: "entra.signins.interactive",
			Fields: interactiveSignInFields,
		},
		{
			ID: "securityAlerts", Path: "/security/alerts_v2?$top=3", UsedBy: "entra.security_alerts",
			Fields: []Field{
				{"id", String, false},
				{"createdDateTime", String, false},
				{"severity", String, false},
				{"serviceSource", String, true},
			},
		},
		{
			ID: "usersCount", Path: "/users/$count", Headers: count, Count: true, UsedBy: "entra.directory_counts",
		},
		// Beta endpoints whose collectors declare only roles graph2otel-live-contract
		// already holds (AuditLog.Read.All or DeviceManagementManagedDevices.Read.All).
		{
			ID:     "signInsNonInteractive",
			Beta:   true,
			Path:   "/auditLogs/signIns?" + signInQuery("nonInteractiveUser"),
			UsedBy: "entra.signins.non_interactive",
			Fields: userSignInFields,
		},
		{
			ID:     "signInsServicePrincipal",
			Beta:   true,
			Path:   "/auditLogs/signIns?" + signInQuery("servicePrincipal"),
			UsedBy: "entra.signins.service_principal",
			Fields: workloadSignInFields,
		},
		{
			ID:     "signInsManagedIdentity",
			Beta:   true,
			Path:   "/auditLogs/signIns?" + signInQuery("managedIdentity"),
			UsedBy: "entra.signins.managed_identity",
			Fields: workloadSignInFields,
		},
		{
			ID:      "managedDevicesBeta",
			Beta:    true,
			Path:    "/deviceManagement/managedDevices?$select=id,deviceName",
			Headers: maxPageSize,
			UsedBy:  "intune.hardware_inventory",
			Fields: []Field{
				{"id", String, false},
				{"deviceName", String, true},
			},
		},
		{
			ID:     "autopilotEvents",
			Beta:   true,
			Path:   "/deviceManagement/autopilotEvents?$top=5",
			UsedBy: "intune.autopilot_events",
			Fields: []Field{
				{"id", String, false},
				{"eventDateTime", String, false},
				{"deviceId", String, true},
				{"deviceSerialNumber", String, true},
				{"enrollmentType", String, true},
				{"deploymentState", String, true},
				{"deviceSetupStatus", String, true},
				{"accountSetupStatus", String, true},
				{"enrollmentFailureDetails", String, true},
				{"deploymentDuration", String, true},
				{"deviceSetupDuration", String, true},
				{"accountSetupDuration", String, true},
			},
		},
		{
			ID:      "uxaBaselines",
			Beta:    true,
			Path:    "/deviceManagement/userExperienceAnalyticsBaselines",
			Headers: maxPageSize,
			UsedBy:  "intune.endpoint_analytics",
			Fields: []Field{
				{"displayName", String, false},
				{"overallScore", Number, false},
				{"isBuiltIn", Bool, false},
			},
		},
		{
			ID:      "uxaBatteryHealthDevicePerformance",
			Beta:    true,
			Path:    "/deviceManagement/userExperienceAnalyticsBatteryHealthDevicePerformance",
			Headers: maxPageSize,
			UsedBy:  "intune.endpoint_analytics",
			Fields: []Field{
				{"deviceId", String, true},
				{"deviceName", String, true},
				{"model", String, true},
				{"manufacturer", String, true},
				{"maxCapacityPercentage", Number, false},
				{"estimatedRuntimeInMinutes", Number, false},
				{"batteryAgeInDays", Number, false},
				{"fullBatteryDrainCount", Number, false},
				{"deviceBatteryCount", Number, false},
				{"deviceBatteriesDetails", Array, true},
				{"deviceBatteryHealthScore", Number, false},
				{"healthStatus", String, false},
			},
		},
		{
			ID:      "uxaResourcePerformance",
			Beta:    true,
			Path:    "/deviceManagement/userExperienceAnalyticsResourcePerformance",
			Headers: maxPageSize,
			UsedBy:  "intune.endpoint_analytics",
			Fields: []Field{
				{"deviceId", String, true},
				{"deviceName", String, true},
				{"model", String, true},
				{"manufacturer", String, true},
				{"cpuDisplayName", String, true},
				{"cpuSpikeTimePercentage", Number, false},
				{"ramSpikeTimePercentage", Number, false},
				{"cpuSpikeTimeScore", Number, false},
				{"ramSpikeTimeScore", Number, false},
				{"averageSpikeTimeScore", Number, false},
				{"cpuSpikeTimePercentageThreshold", Number, false},
				{"ramSpikeTimePercentageThreshold", Number, false},
				{"cpuClockSpeedInMHz", Number, false},
				{"totalRamInMB", Number, false},
				{"totalProcessorCoreCount", Number, false},
				{"diskType", String, false},
				{"machineType", String, false},
				{"deviceResourcePerformanceScore", Number, false},
				{"healthStatus", String, false},
			},
		},
		{
			ID:     "uxaAnomalySeverityOverview",
			Beta:   true,
			Single: true,
			Path:   "/deviceManagement/userExperienceAnalyticsAnomalySeverityOverview",
			UsedBy: "intune.endpoint_analytics",
			Fields: []Field{
				{"lowSeverityAnomalyCount", Number, false},
				{"mediumSeverityAnomalyCount", Number, false},
				{"highSeverityAnomalyCount", Number, false},
				{"informationalSeverityAnomalyCount", Number, false},
			},
		},
		{
			ID:      "uxaWorkFromAnywhereMetricDevices",
			Beta:    true,
			Path:    "/deviceManagement/userExperienceAnalyticsWorkFromAnywhereMetrics/allDevices/metricDevices",
			Headers: maxPageSize,
			UsedBy:  "intune.endpoint_analytics",
			Fields: []Field{
				{"id", String, false},
				{"deviceName", String, true},
				{"serialNumber", String, true},
				{"manufacturer", String, true},
				{"model", String, true},
				{"ownership", String, true},
				{"osDescription", String, true},
				{"osVersion", String, true},
				{"upgradeEligibility", String, false},
				{"healthStatus", String, false},
				{"ramCheckFailed", Bool, false},
				{"storageCheckFailed", Bool, false},
				{"processorCoreCountCheckFailed", Bool, false},
				{"processorSpeedCheckFailed", Bool, false},
				{"tpmCheckFailed", Bool, false},
				{"secureBootCheckFailed", Bool, false},
				{"processorFamilyCheckFailed", Bool, false},
				{"processor64BitCheckFailed", Bool, false},
				{"osCheckFailed", Bool, false},
				{"workFromAnywhereScore", Number, true},
				{"windowsScore", Number, true},
				{"cloudManagementScore", Number, true},
				{"cloudIdentityScore", Number, true},
				{"cloudProvisioningScore", Number, true},
			},
		},
		{
			ID:      "uxaAppHealthDevicePerformance",
			Beta:    true,
			Path:    "/deviceManagement/userExperienceAnalyticsAppHealthDevicePerformance",
			Headers: maxPageSize,
			UsedBy:  "intune.endpoint_analytics",
			Fields: []Field{
				{"deviceId", String, true},
				{"deviceDisplayName", String, true},
				{"deviceModel", String, true},
				{"deviceManufacturer", String, true},
				{"appCrashCount", Number, false},
				{"crashedAppCount", Number, false},
				{"appHangCount", Number, false},
				{"meanTimeToFailureInMinutes", Number, false},
				{"deviceAppHealthScore", Number, false},
				{"healthStatus", String, false},
			},
		},
	}
}

// BetaExclusions lists every operation in spec/graph-beta-surface.json that is
// intentionally omitted from Manifest(), with one reason per operation: {id}
// template, parameterised function, POST, or role not held.
func BetaExclusions() []ExcludedOperation {
	return []ExcludedOperation{
		// entra.agent_risk_detections
		{Path: "/identityProtection/agentRiskDetections", Reason: "role not held: IdentityRiskyAgent.Read.All"},
		// entra.app_ownership
		{Path: "/applications", Reason: "role not held: Application.Read.All"},
		// entra.gsa (excluded by triage scope: AuditLog.Read.All and DeviceManagementManagedDevices.Read.All only; GSA endpoints also require NetworkAccessPolicy.Read.All / NetworkAccess.Read.All on apps without NetworkAccess grants)
		{Path: "/networkAccess/tenantStatus", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		{Path: "/networkAccess/forwardingProfiles", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		{Path: "/networkAccess/filteringPolicies", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		{Path: "/networkAccess/settings/conditionalAccess", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		{Path: "/networkAccess/settings/crossTenantAccess", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		{Path: "/networkAccess/connectivity/remoteNetworks", Reason: "role not held: NetworkAccessPolicy.Read.All, NetworkAccess.Read.All (collector declares Policy.Read.All, outside triage-scoped roles)"},
		// entra.related_tenants
		{Path: "/directory/tenantGovernance/settings", Reason: "role not held: TenantGovernance-Setting.Read.All, TenantGovernance-RelatedTenant.Read.All"},
		{Path: "/directory/tenantGovernance/relatedTenants", Reason: "role not held: TenantGovernance-Setting.Read.All, TenantGovernance-RelatedTenant.Read.All"},
		// entra.network_access_traffic
		{Path: "/networkAccess/logs/traffic", Reason: "role not held: NetworkAccess.Read.All"},
		// entra.pim_alerts
		{Path: "/identityGovernance/roleManagementAlerts/alerts", Reason: "role not held: RoleManagementAlert.Read.Directory"},
		{Path: "/identityGovernance/roleManagementAlerts/alertDefinitions", Reason: "role not held: RoleManagementAlert.Read.Directory"},
		{Path: "/identityGovernance/roleManagementAlerts/alertConfigurations", Reason: "role not held: RoleManagementAlert.Read.Directory"},
		// entra.recommendations
		{Path: "/directory/recommendations", Reason: "role not held: DirectoryRecommendations.Read.All"},
		// entra.risky_agents
		{Path: "/identityProtection/riskyAgents", Reason: "role not held: IdentityRiskyAgent.Read.All"},
		// entra.signin_activity
		{Path: "/reports/appCredentialSignInActivities", Reason: "role not held: Reports.Read.All"},
		{Path: "/reports/servicePrincipalSignInActivities", Reason: "role not held: Reports.Read.All"},
		// entra.service_activity
		{Path: "/reports/serviceActivity/getMetricsForMfaSignInSuccess(inclusiveIntervalStartDateTime={t0},exclusiveIntervalEndDateTime={t1},aggregationIntervalInMinutes={n})", Reason: "parameterised function (also role not held: Reports.Read.All)"},
		{Path: "/reports/serviceActivity/getMetricsForNetworkAccessRemoteNetworkBranchesAlive(inclusiveIntervalStartDateTime={t0},exclusiveIntervalEndDateTime={t1},aggregationIntervalInMinutes={n})", Reason: "parameterised function (also role not held: Reports.Read.All)"},
		// intune.apple_tokens
		{Path: "/deviceManagement/depOnboardingSettings", Reason: "role not held: DeviceManagementServiceConfig.Read.All, DeviceManagementApps.Read.All"},
		// intune.autopilot
		{Path: "/deviceManagement/windowsAutopilotDeploymentProfiles", Reason: "role not held: DeviceManagementServiceConfig.Read.All"},
		{Path: "/deviceManagement/windowsAutopilotDeploymentProfiles/{id}/assignments", Reason: "{id} template (also role not held: DeviceManagementServiceConfig.Read.All)"},
		// intune.certificates
		{Path: "/deviceManagement/deviceConfigurations", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/userPfxCertificates", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidDeviceOwnerImportedPFXCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidDeviceOwnerPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidDeviceOwnerScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidForWorkImportedPFXCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidForWorkPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidForWorkScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidImportedPFXCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidWorkProfilePkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.androidWorkProfileScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.aospDeviceOwnerPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.aospDeviceOwnerScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.iosImportedPFXCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.iosPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.iosScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.macOSImportedPFXCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.macOSPkcsCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.macOSScepCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/deviceConfigurations/{id}/microsoft.graph.windowsPhone81SCEPCertificateProfile/managedDeviceCertificateStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		// intune.connectors
		{Path: "/deviceManagement/ndesConnectors", Reason: "role not held: DeviceManagementServiceConfig.Read.All"},
		{Path: "/deviceManagement/androidManagedStoreAccountEnterpriseSettings", Reason: "role not held: DeviceManagementServiceConfig.Read.All"},
		// intune.cloud_pki
		{Path: "/deviceManagement/cloudCertificationAuthority", Reason: "role not held: DeviceManagementCloudCA.Read.All"},
		{Path: "/deviceManagement/cloudCertificationAuthority/{id}/cloudCertificationAuthorityLeafCertificate", Reason: "{id} template (also role not held: DeviceManagementCloudCA.Read.All)"},
		// intune.device_encryption
		{Path: "/deviceManagement/managedDeviceEncryptionStates", Reason: "live-measured 403 on graph2otel-live-contract (run 51658608798): /beta/deviceManagement/managedDeviceEncryptionStates requires a scope beyond DeviceManagementManagedDevices.Read.All (likely DeviceManagementConfiguration.Read.All)"},
		// intune.hardware_inventory
		{Path: "/deviceManagement/managedDevices/{id}", Reason: "{id} template (also issued as sub-request inside POST /$batch)"},
		// intune.gpo_analytics
		{Path: "/deviceManagement/groupPolicyConfigurations", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/groupPolicyMigrationReports", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		// intune.remediation_run_states
		{Path: "/deviceManagement/deviceHealthScripts/{id}/deviceRunStates", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		// intune.scripts
		{Path: "/deviceManagement/deviceHealthScripts", Reason: "role not held: DeviceManagementScripts.Read.All"},
		{Path: "/deviceManagement/deviceHealthScripts/getRemediationSummary", Reason: "role not held: DeviceManagementScripts.Read.All"},
		{Path: "/deviceManagement/deviceHealthScripts/{id}/runSummary", Reason: "{id} template (also role not held: DeviceManagementScripts.Read.All)"},
		{Path: "/deviceManagement/deviceManagementScripts", Reason: "role not held: DeviceManagementScripts.Read.All"},
		{Path: "/deviceManagement/deviceManagementScripts/{id}/runSummary", Reason: "{id} template (also role not held: DeviceManagementScripts.Read.All)"},
		{Path: "/deviceManagement/deviceShellScripts", Reason: "role not held: DeviceManagementScripts.Read.All"},
		{Path: "/deviceManagement/deviceShellScripts/{id}/runSummary", Reason: "{id} template (also role not held: DeviceManagementScripts.Read.All)"},
		// intune.settings_catalog
		{Path: "/deviceManagement/configurationPolicies", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/intents", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/intents/{id}/deviceStateSummary", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		{Path: "/deviceManagement/templates", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/templates/{id}/deviceStateSummary", Reason: "{id} template (also role not held: DeviceManagementConfiguration.Read.All)"},
		// intune.updates and intune.feature_update_devices
		{Path: "/deviceManagement/windowsDriverUpdateProfiles", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/windowsFeatureUpdateProfiles", Reason: "role not held: DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.ReadWrite.All"},
		{Path: "/deviceManagement/windowsQualityUpdatePolicies", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		{Path: "/deviceManagement/windowsQualityUpdateProfiles", Reason: "role not held: DeviceManagementConfiguration.Read.All"},
		// intune.windows_updates
		{Path: "/admin/windows/updates/updatePolicies", Reason: "role not held: WindowsUpdates.Read.All"},
		{Path: "/admin/windows/updates/deployments", Reason: "role not held: WindowsUpdates.Read.All"},
		// mdca.cloud_discovery
		{Path: "/security/dataDiscovery/cloudAppDiscovery/uploadedStreams", Reason: "role not held: CloudApp-Discovery.Read.All"},
		{Path: "/security/dataDiscovery/cloudAppDiscovery/uploadedStreams/{id}/aggregatedAppsDetails(period=duration'P30D')", Reason: "{id} template and parameterised function (also role not held: CloudApp-Discovery.Read.All)"},
		// purview.dlp_policies
		{Path: "/security/dataSecurityAndGovernance/policyFiles", Reason: "role not held: InformationProtectionPolicy.Read.All"},
		// m365.teams
		{Path: "/teams/{id}/installedApps", Reason: "{id} template (also roles not held: Team.ReadBasic.All, TeamSettings.Read.All, TeamsAppInstallation.ReadForTeam.All, Channel.ReadBasic.All)"},
		{Path: "/teams/{id}/channels", Reason: "{id} template (also roles not held: Team.ReadBasic.All, TeamSettings.Read.All, TeamsAppInstallation.ReadForTeam.All, Channel.ReadBasic.All)"},
		// teams.sip_devices
		{Path: "/teamwork/devices", Reason: "role not held: TeamworkDevice.Read.All"},
		{Path: "/teamwork/devices/{id}/health", Reason: "{id} template (also role not held: TeamworkDevice.Read.All)"},
		// m365.unified_audit
		{Path: "/security/auditLog/queries", Reason: "POST (creates async audit query; also role not held: AuditLogsQuery.Read.All)"},
		{Path: "/security/auditLog/queries/{id}/records", Reason: "{id} template (also role not held: AuditLogsQuery.Read.All)"},
	}
}

// Classify maps a request error to OutcomeMisconfigured (401/403) or returns ok
// false for any other error, which the caller must treat as a failure. A nil error
// is not classified.
func Classify(err error) (Outcome, bool) {
	var he *graphclient.HTTPStatusError
	if errors.As(err, &he) && (he.StatusCode == http.StatusUnauthorized || he.StatusCode == http.StatusForbidden) {
		return OutcomeMisconfigured, true
	}
	return "", false
}

// CheckShape compares one response body with an endpoint's manifest entry. It
// reports field names, never field values, so its errors are safe in a public log.
func CheckShape(ep Endpoint, body []byte) (Outcome, error) {
	if ep.Count {
		s := strings.TrimSpace(string(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))))
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return "", fmt.Errorf("%s: $count body is not a bare integer (used by %s)", ep.ID, ep.UsedBy)
		}
		return OutcomeChecked, nil
	}
	if ep.Single {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(body, &item); err != nil || item == nil {
			return "", fmt.Errorf("%s: body is not a JSON object (used by %s)", ep.ID, ep.UsedBy)
		}
		if err := checkItems(ep, []map[string]json.RawMessage{item}); err != nil {
			return "", err
		}
		return OutcomeChecked, nil
	}
	var page struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return "", fmt.Errorf("%s: body is not a JSON object (used by %s)", ep.ID, ep.UsedBy)
	}
	if len(page.Value) == 0 || bytes.Equal(bytes.TrimSpace(page.Value), []byte("null")) {
		return "", fmt.Errorf("%s: response has no \"value\" array (used by %s)", ep.ID, ep.UsedBy)
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(page.Value, &items); err != nil {
		return "", fmt.Errorf("%s: \"value\" is not an array of objects (used by %s)", ep.ID, ep.UsedBy)
	}
	if len(items) == 0 {
		return OutcomeEmpty, nil
	}
	if len(items) > MaxItems {
		items = items[:MaxItems]
	}
	if err := checkItems(ep, items); err != nil {
		return "", err
	}
	return OutcomeChecked, nil
}

func checkItems(ep Endpoint, items []map[string]json.RawMessage) error {
	problems := map[string]struct{}{}
	for _, item := range items {
		for _, f := range ep.Fields {
			if p := checkField(item, f); p != "" {
				problems[p] = struct{}{}
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	list := make([]string, 0, len(problems))
	for p := range problems {
		list = append(list, p)
	}
	sort.Strings(list)
	return fmt.Errorf("%s: shape drift: %s (used by %s)", ep.ID, strings.Join(list, "; "), ep.UsedBy)
}

func checkField(item map[string]json.RawMessage, f Field) string {
	raw, ok := item[f.Name]
	if !ok {
		return fmt.Sprintf("%q missing", f.Name)
	}
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		if f.Nullable {
			return ""
		}
		return fmt.Sprintf("%q is null, want %s", f.Name, f.Kind)
	}
	if got := kindOf(raw); got != f.Kind {
		return fmt.Sprintf("%q is %s, want %s", f.Name, got, f.Kind)
	}
	return ""
}

func kindOf(raw []byte) Kind {
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case '"':
		return String
	case '{':
		return Object
	case '[':
		return Array
	case 't', 'f':
		return Bool
	default:
		return Number
	}
}
