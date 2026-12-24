// Package requesthost checks the host a request names.
package requesthost

import "strings"

// EndsInDot reports whether the host name in a Host value ends in a dot, which
// names the same host under a second spelling.
func EndsInDot(host string) bool {
	if i := strings.LastIndexByte(host, ':'); i > strings.LastIndexByte(host, ']') {
		host = host[:i]
	}
	return strings.HasSuffix(host, ".") || strings.HasSuffix(strings.ToLower(host), "%2e")
}
