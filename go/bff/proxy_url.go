package bff

import (
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"
)

// ResolveProxyURL maps only the inbound path and query under a fixed upstream.
// Parameters pinned by the base URL take precedence over all inbound values.
func ResolveProxyURL(base, request, stripPrefix string) (*url.URL, error) {
	target, err := url.Parse(base)
	if err != nil || target == nil || target.Host == "" || target.User != nil || target.Scheme != "https" && target.Scheme != "http" {
		return nil, errors.New("invalid upstream base")
	}
	if strings.ContainsFunc(request, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("proxy path has a control character")
	}
	// For HTTP(S) special URLs the browser treats raw backslashes in the path
	// as separators. Never apply that transform to the query.
	pathPart, tail, hasQuery := strings.Cut(request, "?")
	raw := strings.ReplaceAll(pathPart, "\\", "/")
	if hasQuery {
		raw += "?" + tail
	}
	inbound, err := url.Parse(raw)
	if parseErr, ok := err.(*url.Error); ok {
		if _, malformed := parseErr.Err.(url.EscapeError); malformed {
			return nil, errors.New("proxy path segment has a malformed escape sequence")
		}
	}
	if err != nil || inbound == nil || inbound.Host == "" {
		return nil, errors.New("invalid inbound URL")
	}
	path := inbound.EscapedPath()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	stack := make([]string, 0, len(parts))
	for _, p := range parts {
		decoded, err := url.PathUnescape(p)
		if err != nil || !utf8.ValidString(decoded) {
			return nil, errors.New("proxy path segment has a malformed escape sequence")
		}
		// A router that matched the raw path would forward a resolved one that
		// climbs out of the mount, so dot segments are refused, not resolved.
		if decoded == "." || decoded == ".." {
			return nil, errors.New("proxy path has a dot segment")
		}
		if hidesDotSegment(decoded) {
			return nil, errors.New("proxy path segment hides a dot segment")
		}
		stack = append(stack, p)
	}
	path = "/" + strings.Join(stack, "/")
	prefix := strings.TrimSuffix(stripPrefix, "/")
	if prefix != "" {
		if path == prefix {
			path = "/"
		} else if strings.HasPrefix(path, prefix+"/") {
			path = strings.TrimPrefix(path, prefix)
		}
	}
	target.RawPath = strings.TrimSuffix(target.EscapedPath(), "/") + path
	target.Path, err = url.PathUnescape(target.RawPath)
	if err != nil {
		return nil, err
	}
	baseQuery := target.RawQuery
	target.Fragment = ""
	target.RawFragment = ""
	target.ForceQuery = false
	target.RawQuery = inbound.RawQuery
	if baseQuery == "" {
		return target, nil
	}
	type pair struct{ k, v string }
	parse := func(raw string) ([]pair, error) {
		var pairs []pair
		for p := range strings.SplitSeq(raw, "&") {
			if p == "" {
				continue
			}
			k, v, _ := strings.Cut(p, "=")
			key, e := url.QueryUnescape(k)
			if e != nil {
				return nil, e
			}
			value, e := url.QueryUnescape(v)
			if e != nil {
				return nil, e
			}
			pairs = append(pairs, pair{key, value})
		}
		return pairs, nil
	}
	fixed, err := parse(baseQuery)
	if err != nil {
		return nil, err
	}
	from, err := parse(inbound.RawQuery)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, p := range fixed {
		names[p.k] = true
	}
	var out []pair
	for _, p := range from {
		if !names[p.k] {
			out = append(out, p)
		}
	}
	out = append(out, fixed...)
	var query []string
	escape := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(s), "~", "%7E"), "%2A", "*")
	}
	for _, p := range out {
		query = append(query, escape(p.k)+"="+escape(p.v))
	}
	target.RawQuery = strings.Join(query, "&")
	return target, nil
}

// hidesDotSegment reports a decoded segment that an upstream could still
// read as "..": around a decoded separator, before a ";" path parameter, or
// after decoding it once more.
func hidesDotSegment(decoded string) bool {
	climbs := func(s string) bool {
		for _, component := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
			if before, _, _ := strings.Cut(component, ";"); before == ".." {
				return true
			}
		}
		return false
	}
	if climbs(decoded) {
		return true
	}
	again, err := url.PathUnescape(decoded)
	return err == nil && again != decoded && climbs(again)
}
