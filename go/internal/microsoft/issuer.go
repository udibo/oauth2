// Package microsoft binds Microsoft v2 issuers to directory audiences.
package microsoft

import (
	"regexp"
	"strings"
)

const authority = "https://login.microsoftonline.com/"

// Template is valid only in shared discovery documents and signing keys.
const Template = authority + "{tenantid}/v2.0"

var guid = regexp.MustCompile(`\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z`)

// GUID reports whether the complete string is a Microsoft directory or object ID.
func GUID(s string) bool { return guid.MatchString(s) }

// Issuer returns the v2 issuer preserving the exact spelling of the tenant.
func Issuer(tid string) string { return authority + tid + "/v2.0" }

// Directory extracts the path component from an exact Microsoft v2 issuer.
func Directory(issuer string) string {
	s, ok := strings.CutPrefix(issuer, authority)
	if !ok {
		return ""
	}
	tid, ok := strings.CutSuffix(s, "/v2.0")
	if !ok {
		return ""
	}
	return tid
}

// ValidAudience checks a configured audience before any URL construction.
func ValidAudience(s string) bool { return s == "common" || s == "organizations" || GUID(s) }

// Allows checks a concrete directory ID against a configured audience.
func Allows(audience, tid string) bool {
	if !GUID(tid) {
		return false
	}
	switch audience {
	case "common":
		return true
	case "organizations":
		return !strings.EqualFold(tid, "9188040d-6c67-4c5b-b112-36a304b66dad")
	default:
		return strings.EqualFold(audience, tid)
	}
}
