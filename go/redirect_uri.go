package oauth2

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/udibo/oauth2/go/internal/publicsuffix"
)

// PublicSuffixListInfo names the upstream file, retrieval date and SHA-256 of
// the Public Suffix List snapshot compiled into this binary.
func PublicSuffixListInfo() string { return publicsuffix.Info() }

// IsPublicSuffix reports whether names are registered under domain rather than
// at it, using the bundled Public Suffix List with its private section. It
// accepts Unicode or punycode in any case, with or without a trailing dot, and
// reports true for a domain it cannot normalize.
func IsPublicSuffix(domain string) bool { return publicsuffix.Is(domain) }

// RedirectPatternRule identifies the registration check that failed.
type RedirectPatternRule string

const (
	// RedirectPatternSyntax reports a pattern that is not a valid URL.
	RedirectPatternSyntax RedirectPatternRule = "syntax"
	// RedirectPatternScheme reports a pattern whose scheme cannot carry a
	// wildcard.
	RedirectPatternScheme RedirectPatternRule = "scheme"
	// RedirectPatternWildcardCount reports more than one wildcard.
	RedirectPatternWildcardCount RedirectPatternRule = "wildcard-count"
	// RedirectPatternPlacement reports a wildcard outside the leftmost host
	// label.
	RedirectPatternPlacement RedirectPatternRule = "wildcard-placement"
	// RedirectPatternParentDomain reports a wildcard directly under a public
	// suffix.
	RedirectPatternParentDomain RedirectPatternRule = "parent-domain"
)

// RedirectPatternViolation explains why a wildcard redirect registration was
// refused.
type RedirectPatternViolation struct {
	Rule    RedirectPatternRule
	Message string
}

// Error returns the violation message.
func (e *RedirectPatternViolation) Error() string { return e.Message }

// IsRedirectURIPattern reports whether the registration contains a literal wildcard.
func IsRedirectURIPattern(raw string) bool { return strings.Contains(raw, "*") }

// CheckRedirectURIPattern validates a wildcard registration before saving it.
// Literal registrations have no pattern rules. A nil public suffix predicate
// disables wildcard registrations.
func CheckRedirectURIPattern(raw string, isPublicSuffix func(string) bool) error {
	if !IsRedirectURIPattern(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return &RedirectPatternViolation{RedirectPatternSyntax, "expected an absolute redirect URI with a hostname"}
	}
	if u.Scheme != "https" {
		return &RedirectPatternViolation{RedirectPatternScheme, "a wildcard redirect URI requires HTTPS"}
	}
	if strings.Count(raw, "*") != 1 {
		return &RedirectPatternViolation{RedirectPatternWildcardCount, "register exactly one wildcard per redirect URI"}
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return &RedirectPatternViolation{RedirectPatternSyntax, "the hostname contains an empty label"}
	}
	label, parent, _ := strings.Cut(host, ".")
	if !strings.Contains(label, "*") {
		return &RedirectPatternViolation{RedirectPatternPlacement, "put the wildcard in the leftmost hostname label"}
	}
	if strings.HasPrefix(strings.ToLower(label), "xn--") {
		// "*" is not a punycode digit, so the label can never be valid punycode.
		return &RedirectPatternViolation{RedirectPatternSyntax, "the wildcard label starts with xn-- but is not valid punycode"}
	}
	if u.User != nil || strings.ContainsAny(raw, "#\\") {
		return &RedirectPatternViolation{RedirectPatternSyntax, "a redirect URI cannot contain user information, a fragment or a backslash"}
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return &RedirectPatternViolation{RedirectPatternSyntax, "invalid port in redirect URI"}
		}
	}
	if parent == "" {
		return &RedirectPatternViolation{RedirectPatternParentDomain, "the wildcard requires a registrable parent domain"}
	}
	domain, err := idna.Lookup.ToASCII(parent)
	if err != nil || !validDNSName(strings.Replace(label, "*", "x", 1)+"."+domain) {
		return &RedirectPatternViolation{RedirectPatternSyntax, "invalid DNS name in wildcard redirect URI"}
	}
	if isPublicSuffix == nil || isPublicSuffix(domain) || isPublicSuffix("udibo-public-suffix-probe."+domain) {
		return &RedirectPatternViolation{RedirectPatternParentDomain, "register the wildcard under an owned domain and configure a public suffix list"}
	}
	return nil
}

// MatchRedirectURI returns the registration authorizing a callback. A nil
// suffix predicate disables wildcard registrations. Wildcard host matching uses
// ASCII DNS labels. All callbacks must be free of fragments and userinfo.
func MatchRedirectURI(registered []string, requested string, isPublicSuffix func(string) bool) (string, bool) {
	if IsRedirectURIPattern(requested) || safeRedirectURI(requested, true) != nil {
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
		if loopbackRedirect(raw, requested) {
			return raw, true
		}
		host := u.Hostname()
		if !IsRedirectURIPattern(raw) || CheckRedirectURIPattern(raw, isPublicSuffix) != nil ||
			httpsPort(r) != httpsPort(u) {
			continue
		}
		label, parent, ok := strings.Cut(host, ".")
		pattern, domain, _ := strings.Cut(strings.TrimSuffix(r.Hostname(), "."), ".")
		parent, err = idna.Lookup.ToASCII(parent)
		if err != nil || !ok || !validDNSName(label+"."+parent) || !validACELabel(label) {
			continue
		}
		domain, err = idna.Lookup.ToASCII(domain)
		prefix, suffix, _ := strings.Cut(strings.ToLower(pattern), "*")
		label = strings.ToLower(label)
		if err == nil && domain == parent && len(label) > len(prefix)+len(suffix) &&
			strings.HasPrefix(label, prefix) && strings.HasSuffix(label, suffix) {
			return raw, true
		}
	}
	return "", false
}

// loopbackRedirect applies RFC 8252 section 7.3 to the text as sent: only the
// port may differ, and it must be a canonical decimal port from 1 to 65535.
func loopbackRedirect(registered, requested string) bool {
	rScheme, rAuthority, rRest, ok := splitRedirect(registered)
	if !ok {
		return false
	}
	qScheme, qAuthority, qRest, ok := splitRedirect(requested)
	if !ok || rScheme != qScheme || rRest != qRest {
		return false
	}
	rHost, _, ok := splitLoopbackAuthority(rAuthority)
	if !ok || rHost != "127.0.0.1" && rHost != "[::1]" {
		return false
	}
	qHost, qPort, ok := splitLoopbackAuthority(qAuthority)
	return ok && qHost == rHost && (qPort == "" || canonicalPort(qPort[1:]))
}

func splitRedirect(raw string) (scheme, authority, rest string, ok bool) {
	scheme, after, ok := strings.Cut(raw, "://")
	if !ok || scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	end := strings.IndexAny(after, "/?#")
	if end < 0 {
		end = len(after)
	}
	return scheme, after[:end], after[end:], true
}

func splitLoopbackAuthority(authority string) (host, port string, ok bool) {
	host, port = authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			return "", "", false
		}
		host, port = authority[:end+1], authority[end+1:]
	} else if i := strings.IndexByte(authority, ':'); i >= 0 {
		host, port = authority[:i], authority[i:]
	}
	return host, port, port == "" || port[0] == ':'
}

func canonicalPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == port
}

// validACELabel refuses a label that starts with xn-- but is not valid
// punycode, as the WHATWG URL parser does, so every language reads the same
// hosts. Other labels pass.
func validACELabel(label string) bool {
	if !strings.HasPrefix(strings.ToLower(label), "xn--") {
		return true
	}
	decoded, err := idna.Lookup.ToUnicode(label)
	return err == nil && decoded != ""
}

func httpsPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return "443"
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
