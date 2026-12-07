package oauth2

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// ResourcePolicy approves an exact RFC 8707 audience for a new grant. An
// empty resource represents a request without an indicator. Existing grants
// can only reuse their originally approved audience.
type ResourcePolicy func(context.Context, GrantSubject, string, GrantType) (bool, error)

var (
	uriScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*$`)
	uriPath   = regexp.MustCompile(`^(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[A-Fa-f0-9]{2})*$`)
	uriQuery  = regexp.MustCompile(`^(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[A-Fa-f0-9]{2})*$`)
	uriUser   = regexp.MustCompile(`^(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[A-Fa-f0-9]{2})*$`)
	uriHost   = regexp.MustCompile(`^(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[A-Fa-f0-9]{2})*(?::[0-9]*)?$`)
	uriPort   = regexp.MustCompile(`^(?::[0-9]*)?$`)
	uriFuture = regexp.MustCompile(`(?i)^v[0-9a-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$`)
)

func validResourceAuthority(s string) bool {
	if user, host, ok := strings.Cut(s, "@"); ok {
		if !uriUser.MatchString(user) {
			return false
		}
		s = host
	}
	if !strings.HasPrefix(s, "[") {
		return uriHost.MatchString(s)
	}
	literal, port, ok := strings.Cut(s[1:], "]")
	if !ok || !uriPort.MatchString(port) {
		return false
	}
	if uriFuture.MatchString(literal) {
		return true
	}
	addr, err := netip.ParseAddr(literal)
	return err == nil && addr.Is6() && addr.Zone() == ""
}

// ResourceIndicator reads zero or one fragment-free absolute URI and
// preserves its spelling, including the case of the host and percent escapes.
func ResourceIndicator(form url.Values) (string, error) {
	vals, ok := form["resource"]
	if !ok {
		return "", nil
	}
	if len(vals) != 1 {
		return "", oauthFailure("invalid_target")
	}
	raw := vals[0]
	scheme, body, ok := strings.Cut(raw, ":")
	if !ok || !uriScheme.MatchString(scheme) {
		return "", oauthFailure("invalid_target")
	}
	path, query, _ := strings.Cut(body, "?")
	if strings.HasPrefix(path, "//") {
		authority, tail, _ := strings.Cut(path[2:], "/")
		if !validResourceAuthority(authority) {
			return "", oauthFailure("invalid_target")
		}
		path = tail
	}
	if !uriPath.MatchString(path) || !uriQuery.MatchString(query) {
		return "", oauthFailure("invalid_target")
	}
	return raw, nil
}

// Without a policy, resource is an ignored extension parameter.
func acceptedResource(ctx context.Context, policy ResourcePolicy, sub GrantSubject, typ GrantType, form url.Values) (string, error) {
	if policy == nil {
		return "", nil
	}
	raw, err := ResourceIndicator(form)
	if err != nil {
		return "", err
	}
	allowed, err := policy(ctx, sub, raw, typ)
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", oauthFailure("invalid_target")
	}
	return raw, nil
}
func checkBoundResource(enabled bool, form url.Values, bound string) error {
	if !enabled && bound == "" {
		return nil
	}
	raw, err := ResourceIndicator(form)
	if err != nil || raw != "" && raw != bound || bound != "" && !enabled {
		return oauthFailure("invalid_target")
	}
	return nil
}

// A changed or vanished stored credential cannot be released to the caller.
// Both indexes must preserve the audience for the lifetime of a token family.
func checkStoredResource(ctx context.Context, store TokenStore, t *Token, expected string) error {
	changed := func() error {
		var err error
		if t.Refresh != nil && t.Refresh.FamilyID != "" {
			_, err = store.RevokeFamily(ctx, t.Refresh.FamilyID)
		} else {
			_, err = store.Revoke(ctx, t.AccessToken.Expose(), AccessTokenHint)
		}
		return errors.Join(errors.New("token store changed the approved resource"), err)
	}
	if t.Resource != expected {
		return changed()
	}
	if expected == "" {
		return nil
	}
	check := func(v *Token, err error) error {
		if err != nil {
			return err
		}
		if v == nil {
			return oauthFailure("invalid_grant")
		}
		if v.Resource != expected {
			return changed()
		}
		return nil
	}
	if err := check(store.GetToken(ctx, t.AccessToken.Expose())); err != nil {
		return err
	}
	if t.Refresh != nil {
		return check(store.GetRefreshToken(ctx, t.Refresh.Value.Expose()))
	}
	return nil
}
