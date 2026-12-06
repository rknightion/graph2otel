package scalegraph

import (
	"fmt"
	"strings"
	"time"
)

type record map[string]any

// These are projections of the wire shapes in the signins, directoryaudits,
// manageddevices and hardwareinventory live-sample tests. Every value is made
// here. Never read the fixtures' original identities into the generator.
func signIn(i int, at time.Time, slice string) record {
	kind := map[string]int{"interactiveUser": 10, "nonInteractiveUser": 11, "servicePrincipal": 12, "managedIdentity": 13}[slice]
	r := record{
		"id": uid(kind, i), "createdDateTime": at, "correlationId": uid(kind+10, i),
		"appId": uid(30, 1), "appDisplayName": "Synthetic client", "resourceDisplayName": "Synthetic service",
		"resourceId": uid(30, 2), "ipAddress": "192.0.2.1", "clientAppUsed": "Browser",
		"conditionalAccessStatus": "success", "riskLevelDuringSignIn": "none", "riskState": "none",
		"status":                           record{"errorCode": 0, "failureReason": "Other.", "additionalDetails": ""},
		"location":                         record{"countryOrRegion": "GB", "geoCoordinates": record{"latitude": nil, "longitude": nil, "altitude": nil}},
		"deviceDetail":                     record{"deviceId": "", "operatingSystem": "Windows", "isCompliant": false, "isManaged": false, "trustType": nil},
		"appliedConditionalAccessPolicies": []record{{"id": uid(30, 3), "displayName": "Synthetic policy", "result": "success", "enforcedGrantControls": []string{"Mfa"}}},
		"isInteractive":                    slice == "interactiveUser",
	}
	if slice != "interactiveUser" {
		r["signInEventTypes"] = []string{slice}
	}
	if slice == "servicePrincipal" || slice == "managedIdentity" {
		r["servicePrincipalId"], r["servicePrincipalName"] = uid(30, 4), "Synthetic application"
	} else {
		r["userId"], r["userPrincipalName"] = uid(1, i%500_000), upn(i%500_000)
	}
	return r
}

func audit(i int, at time.Time) record {
	return record{
		"id": "Directory_" + uid(14, i), "correlationId": uid(24, i), "activityDateTime": at,
		"activityDisplayName": "Update device", "category": "Device", "loggedByService": "Core Directory",
		"operationType": "Update", "result": "success", "resultReason": "",
		"initiatedBy":       record{"user": nil, "app": record{"appId": nil, "displayName": "Synthetic application", "servicePrincipalId": uid(30, 4)}},
		"additionalDetails": []record{{"key": "DeviceTrustType", "value": "AzureAd"}},
		"targetResources": []record{{
			"id": uid(2, i%100_000), "displayName": "Synthetic target", "type": "Device", "userPrincipalName": nil,
			"modifiedProperties": []record{{"displayName": "IsCompliant", "oldValue": "[false]", "newValue": "[true]"}},
		}},
	}
}

// User and directory-device properties are the bounded slices queried by the
// real count collectors. The values repeat every 12 rows, so filtered counts
// can be computed without scanning the synthetic population for each query.
func user(i int, now time.Time) record {
	return record{
		"id": uid(1, i), "userPrincipalName": upn(i), "accountEnabled": i%4 != 0,
		"userType":              []string{"Guest", "Member", "Member"}[i%3],
		"onPremisesSyncEnabled": []any{true, false, nil}[i%3],
		"signInActivity":        record{"lastSignInDateTime": lastSeen(i, now)},
	}
}

func entraDevice(i int, now time.Time) record {
	return record{
		"id": uid(2, i), "deviceId": uid(4, i), "displayName": fmt.Sprintf("synthetic-entra-%d", i),
		"trustType":   []string{"AzureAd", "ServerAd", "Workplace"}[i%3],
		"isCompliant": i%3 != 0, "isManaged": i%2 == 0, "operatingSystem": osName(i),
		"approximateLastSignInDateTime": lastSeen(i, now),
	}
}

func managedDevice(i int, now time.Time) record {
	return record{
		"id": uid(3, i), "deviceName": fmt.Sprintf("synthetic-intune-%d", i),
		"complianceState": []string{"compliant", "noncompliant", "unknown"}[i%3],
		"isEncrypted":     i%2 == 0, "lastSyncDateTime": lastSeen(i, now),
		"manufacturer": "Synthetic manufacturer", "model": "Synthetic model", "operatingSystem": osName(i),
		"osVersion": "10.0.1", "partnerReportedThreatState": "unknown", "serialNumber": fmt.Sprintf("SYNTHETIC-%d", i),
		"userPrincipalName": upn(i), "wiFiMacAddress": "",
	}
}

func hardwareDevice(i int, now time.Time) record {
	r := managedDevice(i, now)
	r["hardwareInformation"] = record{
		"manufacturer": "Synthetic manufacturer", "productName": "Synthetic product", "totalStorageSpace": int64(256) << 30,
		"freeStorageSpace": int64(128) << 30, "tpmSpecificationVersion": "2.0,0,1.59", "tpmManufacturer": "Synthetic TPM",
		"operatingSystemEdition": "Enterprise", "operatingSystemLanguage": "en-GB", "operatingSystemProductType": 1,
		"deviceLicensingStatus": "25", "batteryLevelPercentage": 0.75, "wiredIPv4Addresses": []string{"192.0.2.2"},
		"isSupervised": false, "isSharedDevice": false,
	}
	return r
}

func osName(i int) string {
	return []string{"Windows", "Mac", "iOS", "iPadOS", "Android", "Linux"}[i%6]
}

func lastSeen(i int, now time.Time) time.Time {
	return now.AddDate(0, 0, -[]int{1, 45, 100}[i%3])
}

func upn(i int) string { return fmt.Sprintf("synthetic-%d@example.invalid", i) }

func uid(kind, i int) string { return fmt.Sprintf("00000000-0000-4000-%04x-%012x", 0x8000+kind, i) }

func project(r record, selection string) record {
	if selection == "" {
		return r
	}
	out := record{}
	for key := range strings.SplitSeq(selection, ",") {
		if value, ok := r[key]; ok {
			out[key] = value
		}
	}
	return out
}
