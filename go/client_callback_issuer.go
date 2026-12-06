package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

func validAuthorizationParam(k string) bool {
	return k != "" && strings.IndexFunc(k, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}) < 0
}
func ownedAuthorizationParam(k string) bool {
	switch strings.ToLower(k) {
	case "response_type", "client_id", "redirect_uri", "state", "code_challenge_method", "code_challenge", "scope", "request", "request_uri", "dpop_jkt", "nonce", "response_mode":
		return true
	}
	return false
}
func checkAuthorizationParams(params map[string]string) error {
	for k := range params {
		if !validAuthorizationParam(k) || ownedAuthorizationParam(k) || strings.EqualFold(k, "max_age") && k != "max_age" {
			return errors.New("invalid or reserved authorization parameter")
		}
	}
	return nil
}
func (c *DirectClient) authorizationEndpoint(ctx context.Context) (string, bool, error) {
	if c.options.AuthorizationEndpoint != "" {
		return c.options.AuthorizationEndpoint, c.options.RequireAuthorizationResponseIssuer == nil || *c.options.RequireAuthorizationResponseIssuer, nil
	}
	fields, err := c.Discover(ctx)
	if err != nil {
		return "", false, err
	}
	target := memberString(fields, "authorization_endpoint")
	if err := safeEndpoint(target, c.options.AllowLoopbackHTTP); err != nil {
		return "", false, err
	}
	required := false
	if v := fields["authorization_response_iss_parameter_supported"]; v != nil {
		var b *bool
		if json.Unmarshal(v, &b) != nil || b == nil {
			return "", false, errors.New("invalid issuer response metadata")
		}
		required = *b
	}
	return target, required, nil
}
func (c *DirectClient) alternateIssuer(origin string) (string, error) {
	if origin == "" {
		return "", nil
	}
	if err := safeEndpoint(origin, c.options.AllowLoopbackHTTP); err != nil {
		return "", err
	}
	u, _ := url.Parse(origin)
	if origin != u.Scheme+"://"+u.Host {
		return "", errors.New("authorization origin must be a scheme and authority")
	}
	issuer, e := url.Parse(c.options.Issuer)
	if e != nil || issuer.Host == "" {
		return "", errors.New("missing configured issuer")
	}
	issuer.Scheme, issuer.Host = u.Scheme, u.Host
	return issuer.String(), nil
}

func verifyCallbackIssuer(q url.Values, issuer, alternate string, required bool) error {
	vals := q["iss"]
	if len(vals) == 0 && !required {
		return nil
	}
	if len(vals) != 1 || vals[0] == "" || vals[0] != issuer && vals[0] != alternate {
		return ErrInvalidCallback
	}
	return nil
}

// VerifyAuthorizationResponseIssuer checks all iss values against trusted
// issuer metadata. An optional origin must come from application configuration,
// just as it does for AuthorizeWithOptions. Callback also checks its stored policy.
func (c *DirectClient) VerifyAuthorizationResponseIssuer(ctx context.Context, params url.Values, origin string) (failure error) {
	defer finishClientExchange(ctx, &failure)
	if err := ctx.Err(); err != nil {
		return err
	}
	alt, err := c.alternateIssuer(origin)
	if err != nil {
		return err
	}
	_, required, err := c.authorizationEndpoint(ctx)
	if err != nil {
		return err
	}
	return verifyCallbackIssuer(params, c.options.Issuer, alt, required)
}
