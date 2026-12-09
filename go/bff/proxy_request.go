package bff

import (
	"errors"
	"net/http"
	"path"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// ProxyOptions configures the reverse proxy mounted for Options.ProxyBase.
type ProxyOptions struct {
	// MountPath defaults to /api and is stripped before appending the request path.
	MountPath  string
	KeepPrefix bool
	// ForwardHeaders replaces the default list. An explicit empty slice forwards none.
	ForwardHeaders    []string
	DisableRetryOn401 bool
}

// DefaultProxyForwardHeaders returns the request headers the proxy forwards
// upstream when ProxyOptions.ForwardHeaders is nil.
func DefaultProxyForwardHeaders() []string {
	return []string{"Accept", "Accept-Language", "Content-Language", "Content-Type", "If-Match", "If-Modified-Since", "If-None-Match", "If-Unmodified-Since", "Range", "User-Agent", "Baggage", "Traceparent", "Tracestate", "X-Request-ID"}
}

func (p ProxyOptions) matches(requestPath string) bool {
	return requestPath == p.MountPath || strings.HasPrefix(requestPath, p.MountPath+"/")
}

func (p *ProxyOptions) resolve(csrf string, routes Paths) (map[string]bool, error) {
	if p.MountPath == "" {
		p.MountPath = "/api"
	}
	mount := p.MountPath
	if mount == "/" || path.Clean(mount) != mount || returnPath(mount, "") == "" || strings.ContainsAny(mount, "?%#") {
		return nil, errors.New("proxy mount must be a canonical local path")
	}
	for _, endpoint := range []string{routes.Login, routes.Callback, routes.Session, routes.Logout, routes.Backchannel} {
		if p.matches(endpoint) {
			return nil, errors.New("proxy mount overlaps a BFF endpoint")
		}
	}
	headers := p.ForwardHeaders
	if headers == nil {
		headers = DefaultProxyForwardHeaders()
	}
	allowed := make(map[string]bool, len(headers))
	for _, name := range headers {
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, errors.New("invalid proxy request header name")
		}
		key := strings.ToLower(name)
		if strings.EqualFold(key, csrf) {
			continue
		}
		switch key {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "accept-encoding", "authorization", "content-length", "cookie", "cookie2", "host", "dpop":
			continue
		}
		allowed[key] = true
	}
	return allowed, nil
}

func copyProxyRequestHeaders(dst, src http.Header, allowed map[string]bool) {
	hop := connectionHeaders(src)
	for name, values := range src {
		key := strings.ToLower(name)
		if allowed[key] && !hop[key] {
			for _, v := range values {
				dst.Add(name, v)
			}
		}
	}
}
