package bff

import (
	"net/http"
	"net/url"
	"strings"
)

// Copy resource metadata without letting an upstream set browser credentials,
// change this origin's security policy, or control the downstream transport.
func copyProxyHeaders(dst, src http.Header, request, base *url.URL, prefix string) {
	connection := connectionHeaders(src)
	for key, values := range src {
		name := strings.ToLower(key)
		if connection[name] || strings.HasPrefix(name, "access-control-") ||
			strings.HasPrefix(name, "cross-origin-") || strings.HasPrefix(name, "x-accel-") {
			continue
		}
		switch name {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
			"set-cookie", "set-cookie2", "cache-control", "content-length",
			"alt-svc", "clear-site-data", "content-security-policy", "content-security-policy-report-only", "nel", "permissions-policy", "referrer-policy", "refresh", "report-to", "reporting-endpoints", "service-worker-allowed", "strict-transport-security", "x-content-type-options", "x-sendfile":
			continue
		}
		for _, value := range values {
			if name == "location" || name == "content-location" {
				value = proxyLocation(request, base, prefix, value)
				if value == "" {
					continue
				}
			}
			dst.Add(key, value)
		}
	}
	for _, line := range dst.Values("Vary") {
		for field := range strings.SplitSeq(line, ",") {
			if strings.TrimSpace(field) == "*" || strings.EqualFold(strings.TrimSpace(field), "Cookie") {
				return
			}
		}
	}
	dst.Add("Vary", "Cookie")
}

func proxyLocation(request, base *url.URL, prefix, value string) string {
	if strings.Contains(value, "\\") {
		return ""
	}
	resolved, err := request.Parse(value)
	if err != nil || resolved.User != nil || resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	basePath := strings.TrimSuffix(base.EscapedPath(), "/")
	path := resolved.EscapedPath()
	if !strings.EqualFold(resolved.Host, base.Host) || resolved.Scheme != base.Scheme ||
		path != basePath && !strings.HasPrefix(path, basePath+"/") {
		return resolved.String()
	}
	suffix := strings.TrimPrefix(path, basePath)
	if suffix == "" {
		suffix = "/"
	}
	local := prefix + suffix
	if strings.HasPrefix(local, "//") {
		// A browser reads "//host" as another site: keep the upstream's own
		// URL rather than turn it into an open redirect.
		return resolved.String()
	}
	if resolved.ForceQuery || resolved.RawQuery != "" {
		local += "?" + resolved.RawQuery
	}
	if resolved.Fragment != "" {
		local += "#" + resolved.EscapedFragment()
	}
	return local
}

func connectionHeaders(src http.Header) map[string]bool {
	connection := make(map[string]bool)
	for _, line := range src.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
			connection[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	return connection
}
