package bff

import (
	"net/url"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// DefaultMaxReturnToLength is the longest return path SafeReturnTo accepts by
// default, in UTF-16 code units.
const DefaultMaxReturnToLength = 2048

// ReturnToOptions controls SafeReturnTo.
type ReturnToOptions struct {
	// Fallback is trusted application configuration and defaults to "/".
	Fallback string
	// MaxLength counts UTF-16 code units. Nil selects 2048. -1 removes the cap.
	MaxLength *int
}

// SafeReturnTo accepts an in-app path that still resolves to the same origin.
// The returned value retains the caller's query, fragment and escapes.
func SafeReturnTo(value string, o ReturnToOptions) string {
	if _, ok := resolvedReturnPath(value, o.MaxLength); ok {
		return value
	}
	if o.Fallback != "" {
		return o.Fallback
	}
	return "/"
}

func resolvedReturnPath(value string, limit *int) (string, bool) {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return "", false
	}
	maxUnits := DefaultMaxReturnToLength
	if limit != nil {
		maxUnits = *limit
	}
	units := 0
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
		units += utf16.RuneLen(r)
		if maxUnits != -1 && units > maxUnits {
			return "", false
		}
	}
	if !utf8.ValidString(value) {
		return "", false
	}
	u, err := url.Parse(value)
	if err != nil || u.IsAbs() || u.Host != "" {
		return "", false
	}
	path, _, _ := strings.Cut(value, "?")
	path, _, _ = strings.Cut(path, "#")
	if strings.ContainsRune(path, '\\') {
		return "", false
	}
	// A browser resolves literal and percent-encoded dot segments before using
	// the path. Keep empty segments so a leading double slash remains visible.
	parts := strings.Split(u.EscapedPath()[1:], "/")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil {
			return "", false
		}
		switch decoded {
		case ".", "..":
			if decoded == ".." && len(out) > 0 {
				out = out[:len(out)-1]
			}
			if i == len(parts)-1 {
				out = append(out, "")
			}
		default:
			out = append(out, part)
		}
	}
	normalized := "/" + strings.Join(out, "/")
	return normalized, !strings.HasPrefix(normalized, "//")
}

// LoginContinuationOptions controls LoginContinuation.
type LoginContinuationOptions struct {
	ReturnToOptions
	// AuthorizeEndpoint is a trusted path or absolute authorization endpoint.
	AuthorizeEndpoint string
	// LoginPath defaults to "/auth/login".
	LoginPath string
}

// LoginContinuation preserves the state of an in-flight authorization request.
// Other destinations are carried as an encoded return_to parameter.
func LoginContinuation(returnTo string, o LoginContinuationOptions) string {
	target := SafeReturnTo(returnTo, o.ReturnToOptions)
	if o.AuthorizeEndpoint != "" {
		endpoint, err := url.Parse(o.AuthorizeEndpoint)
		if err == nil {
			path, ok := resolvedReturnPath(target, o.MaxLength)
			authPath, valid := resolvedReturnPath(endpoint.EscapedPath(), nil)
			if ok && valid && path == authPath {
				return target
			}
		}
	}
	login := o.LoginPath
	if login == "" {
		login = "/auth/login"
	}
	return login + "?return_to=" + strings.ReplaceAll(url.QueryEscape(target), "+", "%20")
}
