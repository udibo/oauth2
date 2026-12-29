// Package publicsuffix classifies domains with the Public Suffix List snapshot
// that every port of this library shares.
package publicsuffix

import (
	_ "embed"
	"strings"
	"sync"

	"golang.org/x/net/idna"
)

//go:embed public-suffix-list.txt
var file string

type snapshot struct {
	info  string
	rules map[string]struct{}
}

var load = sync.OnceValue(func() snapshot {
	var header []string
	rules := make(map[string]struct{}, strings.Count(file, "\n"))
	for line := range strings.Lines(file) {
		line = strings.TrimSpace(line)
		if comment, ok := strings.CutPrefix(line, "# "); ok {
			header = append(header, comment)
		} else if line != "" {
			rules[line] = struct{}{}
		}
	}
	return snapshot{strings.Join(header[1:4], ", "), rules}
})

// Info names the snapshot's upstream file, retrieval date and SHA-256.
func Info() string { return load().info }

// Is reports whether the whole domain is a public suffix. It accepts Unicode or
// punycode in any case, with or without a trailing dot. A domain it cannot
// normalize counts as a public suffix, so a caller bounding a wildcard refuses it.
func Is(domain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	if strings.ContainsFunc(domain, func(r rune) bool { return r < '!' || r > '~' }) {
		ascii, err := idna.Lookup.ToASCII(domain)
		if err != nil {
			return true
		}
		domain = ascii
	}
	domain = strings.ToLower(domain)
	if domain == "" || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return true
	}
	return suffix(domain) == domain
}

// maxDomain is the longest DNS name in text form (RFC 1035 section 2.3.4).
const maxDomain = 253

// suffix applies the publicsuffix.org algorithm to a lowercase punycode domain.
// A name too long for DNS is its own suffix, which bounds the work.
func suffix(domain string) string {
	if len(domain) > maxDomain {
		return domain
	}
	rules := load().rules
	labels := strings.Split(domain, ".")
	matched := labels[len(labels)-1]
	parent := ""
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		if _, ok := rules["!"+candidate]; ok {
			return parent
		}
		_, exact := rules[candidate]
		_, wildcard := rules["*."+parent]
		if exact || wildcard {
			matched = candidate
		}
		parent = candidate
	}
	return matched
}

// List serves the snapshot to net/http/cookiejar.
type List struct{}

// PublicSuffix returns the public suffix of a lowercase punycode domain.
func (List) PublicSuffix(domain string) string { return suffix(domain) }

// String describes the snapshot.
func (List) String() string { return Info() }
