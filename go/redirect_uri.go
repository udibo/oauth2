package oauth2

import (
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// IsPublicSuffix uses the Mozilla list, including its private domain section.
func IsPublicSuffix(domain string) bool {
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return suffix == domain
}

// MatchRedirectURI returns the registration authorizing a callback. A nil
// suffix predicate disables wildcard registrations. Wildcard host matching uses
// ASCII DNS labels. All callbacks must be free of fragments and userinfo.
func MatchRedirectURI(registered []string, requested string, isPublicSuffix func(string) bool) (string, bool) {
	if strings.Contains(requested, "*") || safeEndpoint(requested, true) != nil {
		return "", false
	}
	u, _ := url.Parse(requested)
	if slices.Contains(registered, requested) {
		return requested, true
	}
	for _, raw := range registered {
		r, err := url.Parse(raw)
		if err != nil || r.User != nil || strings.ContainsAny(raw, "#\\") || r.Scheme != u.Scheme ||
			r.EscapedPath() != u.EscapedPath() || r.RawQuery != u.RawQuery || r.ForceQuery != u.ForceQuery {
			continue
		}
		host := u.Hostname()
		if (host == "127.0.0.1" || host == "::1") && r.Hostname() == host {
			return raw, true
		}
		if isPublicSuffix == nil || u.Scheme != "https" || r.Port() != u.Port() || strings.Count(raw, "*") != 1 {
			continue
		}
		label, parent, ok := strings.Cut(strings.ToLower(host), ".")
		pattern, domain, _ := strings.Cut(strings.ToLower(r.Hostname()), ".")
		prefix, suffix, wildcard := strings.Cut(pattern, "*")
		if !ok || !wildcard || domain != parent || !validDNSName(host) || len(label) <= len(prefix)+len(suffix) ||
			!strings.HasPrefix(label, prefix) || !strings.HasSuffix(label, suffix) {
			continue
		}
		if !isPublicSuffix(parent) && !isPublicSuffix("udibo-public-suffix-probe."+parent) {
			return raw, true
		}
	}
	return "", false
}

func validDNSName(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
