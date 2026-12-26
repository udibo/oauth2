package oauth2

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ClientAuthMethod is how a client authenticates to the token endpoint.
type ClientAuthMethod string

const (
	// AuthNone sends only client_id, for public clients.
	AuthNone ClientAuthMethod = "none"
	// AuthClientSecretBasic sends the client secret with HTTP Basic
	// authentication.
	AuthClientSecretBasic ClientAuthMethod = "client_secret_basic"
	// AuthClientSecretPost sends the client secret in the request body.
	AuthClientSecretPost ClientAuthMethod = "client_secret_post"
)

// AuthorizationRequest binds a PKCE verifier to one client, redirect and
// state. Keep it in the initiating user's server-side session until callback.
type AuthorizationRequest struct {
	URL     string
	State   string
	pending *pendingAuthorization
}
type pendingAuthorization struct {
	returnTo                          string
	client                            *DirectClient
	state, verifier, redirect, issuer string
	alternateIssuer                   string
	requireIssuer                     bool
	maxAge                            RecordedMaxAge
	expires                           time.Time
	used                              atomic.Bool
}

// Authorize creates a single-use authorization request for the supplied
// registered redirect URI. Each call creates new state and verifier values.
func (c *DirectClient) Authorize(ctx context.Context, redirectURI string, scope Scope) (*AuthorizationRequest, error) {
	return c.AuthorizeWithParams(ctx, redirectURI, scope, nil)
}

// AuthorizeWithParams adds non-reserved provider parameters to the request.
func (c *DirectClient) AuthorizeWithParams(ctx context.Context, redirectURI string, scope Scope, extra map[string]string) (*AuthorizationRequest, error) {
	return c.AuthorizeWithOptions(ctx, LoginOptions{RedirectURI: redirectURI, Scope: scope, Extra: extra})
}

// LoginOptions describes one authorization request. Origin, when supplied by
// the application, retargets the authorization endpoint. RedirectURI is the
// exact registered callback for this application.
type LoginOptions struct {
	RedirectURI, Origin string
	Scope               Scope
	Extra               map[string]string
	MaxAge              RecordedMaxAge
}

// AuthorizeWithOptions creates a single-use request with pinned callback controls.
func (c *DirectClient) AuthorizeWithOptions(ctx context.Context, o LoginOptions) (result *AuthorizationRequest, failure error) {
	defer finishClientExchange(ctx, &failure)
	redirectURI, scope, maxAge := o.RedirectURI, o.Scope, o.MaxAge
	if err := checkAuthorizationParams(o.Extra); err != nil {
		return nil, err
	}
	if err := safeRedirectURI(redirectURI, c.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	redirect, _ := url.Parse(redirectURI)
	fixed, err := url.ParseQuery(redirect.RawQuery)
	if err != nil {
		return nil, err
	}
	for _, key := range []string{"code", "state", "iss", "error", "error_description", "error_uri"} {
		if fixed.Has(key) {
			return nil, errors.New("redirect URI includes a response parameter")
		}
	}
	target, required, err := c.authorizationEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	alternate, err := c.alternateIssuer(o.Origin)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(target)
	if o.Origin != "" {
		origin, _ := url.Parse(o.Origin)
		u.Scheme, u.Host = origin.Scheme, origin.Host
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, err
	}
	for k := range query {
		if ownedAuthorizationParam(k) || strings.EqualFold(k, "max_age") && k != "max_age" {
			query.Del(k)
		}
	}
	for k, v := range c.options.AuthorizationParams {
		query.Set(k, v)
	}
	for k, v := range o.Extra {
		query.Set(k, v)
	}
	p := &pendingAuthorization{client: c, state: NewVerifier(), verifier: NewVerifier(), redirect: redirectURI, issuer: c.options.Issuer, alternateIssuer: alternate, requireIssuer: required, expires: c.options.Clock().Add(c.options.AuthRequestTTL)}
	query.Set("response_type", "code")
	query.Set("client_id", c.options.ClientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("state", p.state)
	query.Set("code_challenge_method", "S256")
	query.Set("code_challenge", S256Challenge(p.verifier))
	if scope.Present() {
		query.Set("scope", scope.String())
	} else {
		query.Del("scope")
	}
	if !maxAge.Recorded() && query.Has("max_age") {
		v, err := strconv.ParseUint(query.Get("max_age"), 10, 53)
		if err != nil || len(query["max_age"]) != 1 {
			return nil, errors.New("invalid endpoint max_age")
		}
		maxAge = MaxAgeSeconds(v)
	}
	p.maxAge = NoMaxAgeRequested()
	if v, ok := maxAge.Seconds(); ok {
		if v > 1<<53-1 || !scope.Has("openid") {
			return nil, errors.New("max_age requires openid scope and a safe integer")
		}
		query.Set("max_age", strconv.FormatUint(v, 10))
		p.maxAge = maxAge
	} else {
		query.Del("max_age")
	}
	u.RawQuery = query.Encode()
	return &AuthorizationRequest{URL: u.String(), State: p.state, pending: p}, nil
}

// ErrInvalidCallback marks a malformed, unbound, or previously consumed
// authorization response. Inspect with errors.Is across the client boundary.
var ErrInvalidCallback = errors.New("invalid authorization callback")

func callbackQuery(redirect, raw string) (url.Values, error) {
	expected, err := url.Parse(redirect)
	if err != nil {
		return nil, errors.Join(ErrInvalidCallback, err)
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || strings.Contains(raw, "#") || u.Scheme != expected.Scheme || u.Host != expected.Host || u.EscapedPath() != expected.EscapedPath() {
		return nil, fmt.Errorf("%w: callback redirect mismatch", ErrInvalidCallback)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.Join(ErrInvalidCallback, err)
	}
	for k, v := range expected.Query() {
		if !slices.Equal(query[k], v) {
			return nil, fmt.Errorf("%w: callback redirect query mismatch", ErrInvalidCallback)
		}
	}
	for _, key := range []string{"state", "code", "error", "iss", "error_uri", "error_description"} {
		if len(query[key]) > 1 {
			return nil, fmt.Errorf("%w: repeated callback parameter", ErrInvalidCallback)
		}
	}
	return query, nil
}

// Callback validates the reply and consumes the pending request before the
// network exchange. Its token result is for OAuth access, not user identity.
func (a *AuthorizationRequest) Callback(ctx context.Context, raw string) (result *ClientToken, failure error) {
	return tokenOnly(a.CallbackResult(ctx, raw))
}

// CallbackResult also returns the wire response and recorded continuation.
func (a *AuthorizationRequest) CallbackResult(ctx context.Context, raw string) (result *ClientExchange, failure error) {
	defer finishClientExchange(ctx, &failure)
	if a == nil || a.pending == nil {
		return nil, fmt.Errorf("%w: missing pending authorization", ErrInvalidCallback)
	}
	p := a.pending
	query, err := callbackQuery(p.redirect, raw)
	if err != nil {
		return nil, errors.Join(ErrInvalidCallback, err)
	}
	return p.exchangeCallback(ctx, query)
}

func (p *pendingAuthorization) exchangeCallback(ctx context.Context, query url.Values) (*ClientExchange, error) {
	if subtle.ConstantTimeCompare([]byte(p.state), []byte(query.Get("state"))) != 1 {
		return nil, fmt.Errorf("%w: callback state mismatch", ErrInvalidCallback)
	}
	if err := verifyCallbackIssuer(query, p.issuer, p.alternateIssuer, p.requireIssuer); err != nil {
		return nil, err
	}
	if p.used.Swap(true) || !p.client.options.Clock().Before(p.expires) {
		return nil, fmt.Errorf("%w: spent or expired authorization request", ErrInvalidCallback)
	}
	if query.Has("error") {
		if query.Has("code") {
			return nil, fmt.Errorf("%w: ambiguous callback", ErrInvalidCallback)
		}
		if _, known := errorCodes[query.Get("error")]; !known {
			return nil, fmt.Errorf("%w: authorization endpoint refused request", ErrInvalidCallback)
		}
		return nil, upstreamError(query.Get("error"), query.Get("error_description"), nil)
	}
	code := query.Get("code")
	if code == "" {
		return nil, fmt.Errorf("%w: missing code", ErrInvalidCallback)
	}
	result, err := p.client.ExchangeAuthorizationCodeResult(ctx, code, p.redirect, p.verifier)
	if err != nil {
		return nil, err
	}
	result.MaxAge = p.maxAge
	result.ReturnTo = p.returnTo
	if limit, ok := p.maxAge.Seconds(); ok {
		claims, err := p.client.VerifyIDToken(ctx, result.Token, "")
		if err != nil {
			return nil, err
		}
		at, ok := numericDate(claims["auth_time"])
		if !ok {
			return nil, ErrAuthenticationAge
		}
		age := float64(p.client.options.Clock().Unix()) - (float64(at.Unix()) + float64(at.Nanosecond())/1e9)
		// max_age=0 asks for a sign-in during this request, which lives at
		// most authRequestLifetime; an older auth_time shows the issuer
		// reused a session.
		if limit == 0 {
			limit = uint64(authRequestLifetime / time.Second)
		}
		if age < -60 || age > float64(limit)+60 {
			return nil, ErrAuthenticationAge
		}
	}
	return result, nil
}

// ExchangeAuthorizationCode redeems an authorization code using a private
// verifier. A caller managing its own browser flow must validate callback
// state, issuer, lifetime and browser binding before calling this method.
func (c *DirectClient) ExchangeAuthorizationCode(ctx context.Context, code, redirectURI, verifier string) (*ClientToken, error) {
	return tokenOnly(c.ExchangeAuthorizationCodeResult(ctx, code, redirectURI, verifier))
}

// ExchangeAuthorizationCodeResult also returns validated token response members.
func (c *DirectClient) ExchangeAuthorizationCodeResult(ctx context.Context, code, redirectURI, verifier string) (result *ClientExchange, failure error) {
	defer finishClientExchange(ctx, &failure)
	if code == "" || !ValidVerifier(verifier) || safeRedirectURI(redirectURI, c.options.AllowLoopbackHTTP) != nil {
		return nil, errors.New("invalid authorization code, proof key or redirect URI")
	}
	target, err := c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	return c.exchangeResult(ctx, target, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}})
}

// Refresh exchanges a refresh token, retaining it if the endpoint does not
// rotate it. The caller commits the returned credential to its session.
func (c *DirectClient) Refresh(ctx context.Context, refresh string) (*ClientToken, error) {
	return c.RefreshWithScope(ctx, refresh, Scope{})
}

// RefreshWithScope requests narrowed access on a refresh exchange.
func (c *DirectClient) RefreshWithScope(ctx context.Context, refresh string, scope Scope) (*ClientToken, error) {
	return tokenOnly(c.RefreshResult(ctx, refresh, scope))
}

// RefreshResult preserves the original response even when the existing refresh
// credential must be retained in the local token bundle.
func (c *DirectClient) RefreshResult(ctx context.Context, refresh string, scope Scope) (*ClientExchange, error) {
	return c.RefreshWithOptions(ctx, refresh, RefreshExchangeOptions{Scope: scope})
}

// RefreshExchangeOptions are the optional inputs of a refresh exchange.
type RefreshExchangeOptions struct {
	// Scope narrows the access requested; empty keeps the granted scope.
	Scope Scope
	// IDToken is the ID token held from the earlier exchange. When set, an ID
	// token in the refresh response must carry the same iss and sub (OpenID
	// Connect Core 1.0 §12.2), or the refresh fails with ErrInvalidIDToken.
	IDToken Secret
}

// RefreshWithOptions runs a refresh exchange and returns the whole response.
// Pass the session's ID token in IDToken so a refreshed ID token is checked
// against it.
//
//	next, err := client.RefreshWithOptions(ctx, session.RefreshToken.Expose(), oauth2.RefreshExchangeOptions{IDToken: session.IDToken})
func (c *DirectClient) RefreshWithOptions(ctx context.Context, refresh string, o RefreshExchangeOptions) (result *ClientExchange, failure error) {
	defer finishClientExchange(ctx, &failure)
	if refresh == "" {
		return nil, errors.New("missing refresh token")
	}
	target, err := c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	if o.Scope.Present() {
		form.Set("scope", o.Scope.String())
	}
	t, err := c.exchangeResultWithOriginal(ctx, target, form, o.IDToken)
	if err != nil {
		return nil, err
	}
	if t.Token.RefreshToken.IsEmpty() {
		t.Token.RefreshToken = secret(refresh)
	}
	return t, nil
}

// Revoke sends a credential to the issuer's RFC 7009 endpoint.
func (c *DirectClient) Revoke(ctx context.Context, token, hint string) error {
	return c.revoke(ctx, token, hint, false)
}

func (c *DirectClient) revoke(ctx context.Context, token, hint string, logout bool) (failure error) {
	defer finishClientExchange(ctx, &failure)
	if token == "" {
		return errors.New("missing token")
	}
	target := c.options.RevocationEndpoint
	if target == "" {
		fields, err := c.Discover(ctx)
		if err != nil {
			return err
		}
		if _, present := fields["revocation_endpoint"]; logout && !present {
			slog.WarnContext(ctx, "Skipped refresh token revocation during sign-out: no revocation endpoint")
			return nil
		}
		target = memberString(fields, "revocation_endpoint")
		if err := safeEndpoint(target, c.options.AllowLoopbackHTTP); err != nil {
			return err
		}
	}
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	_, status, err := c.postOrGet(ctx, target, form, 65536)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("revocation endpoint returned HTTP %d", status)
	}
	return nil
}

// DoBearer sends req to the caller's trusted resource origin, attaches a
// bearer access token and refuses redirects. The caller closes the response.
func (c *DirectClient) DoBearer(ctx context.Context, req *http.Request, resourceOrigin string, token *ClientToken) (result *http.Response, failure error) {
	defer finishClientExchange(ctx, &failure)
	if token == nil || !strings.EqualFold(token.TokenType, "Bearer") {
		return nil, errors.New("bearer token required")
	}
	return c.DoResource(ctx, req, resourceOrigin, token)
}

// AuthorizeResourceRequest creates a request with a session credential for a
// trusted origin. It supports in-process resource handlers and signs a fresh
// DPoP proof for sender-constrained credentials.
func (c *DirectClient) AuthorizeResourceRequest(ctx context.Context, req *http.Request, resourceOrigin string, token *ClientToken) (*http.Request, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req == nil || req.URL == nil || token == nil || token.AccessToken.IsEmpty() || StoredExpired(c.options.Clock(), token.ExpiresAt, 0) {
		return nil, errors.New("missing or expired bearer credential")
	}
	if err := safeEndpoint(resourceOrigin, c.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	origin, _ := url.Parse(resourceOrigin)
	target := req.URL
	if (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.ForceQuery || target.Scheme != origin.Scheme || target.Host != origin.Host || target.User != nil || target.Fragment != "" || (req.Host != "" && req.Host != origin.Host) {
		return nil, errors.New("resource origin mismatch")
	}
	out := req.Clone(ctx)
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	switch {
	case strings.EqualFold(token.TokenType, "DPoP") && c.options.DPoPKey != nil:
		proof, err := c.options.DPoPKey.Proof(c.options.Clock, out.Method, out.URL.String(), token.AccessToken.Expose(), "")
		if err != nil {
			return nil, err
		}
		out.Header.Set("DPoP", proof)
		out.Header.Set("Authorization", "DPoP "+token.AccessToken.Expose())
	case strings.EqualFold(token.TokenType, "Bearer") && c.options.DPoPKey == nil:
		out.Header.Del("DPoP")
		out.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
	default:
		return nil, errors.New("token binding mismatch")
	}
	return out, nil
}

// DoResource sends a bearer or DPoP credential only to the trusted resource
// origin. Each sender-constrained request receives a fresh proof.
func (c *DirectClient) DoResource(ctx context.Context, req *http.Request, resourceOrigin string, token *ClientToken) (result *http.Response, failure error) {
	defer finishClientExchange(ctx, &failure)
	out, err := c.AuthorizeResourceRequest(ctx, req, resourceOrigin, token)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(out)
	if err != nil || c.options.DPoPKey == nil || res.StatusCode != http.StatusUnauthorized || !reportsChallengeError(res.Header.Values("WWW-Authenticate"), "DPoP", "use_dpop_nonce") {
		return res, err
	}
	nonces := res.Header.Values("DPoP-Nonce")
	if len(nonces) != 1 || nonces[0] == "" || out.Body != nil && out.Body != http.NoBody && out.GetBody == nil {
		return res, nil
	}
	res.Body.Close()
	retry := out.Clone(ctx)
	proof, err := c.options.DPoPKey.Proof(c.options.Clock, retry.Method, retry.URL.String(), token.AccessToken.Expose(), nonces[0])
	if err != nil {
		return nil, err
	}
	if out.GetBody != nil {
		retry.Body, err = out.GetBody()
		if err != nil {
			return nil, err
		}
	}
	retry.Header.Set("DPoP", proof)
	return c.http.Do(retry)
}

// DoResourceWithRefresh retries once after the resource answers 401 with an
// invalid_token challenge. A request body must be replayable for a retry.
// Its refresh holds no ID token, so it does not compare a refreshed ID token
// with the session's; a caller holding one uses DoResourceWithRefreshFunc with
// RefreshWithOptions instead.
// Persist the returned credential even when sending the retried request fails.
// Callers serialize refreshes for each session.
func (c *DirectClient) DoResourceWithRefresh(ctx context.Context, req *http.Request, origin string, token *ClientToken) (response *http.Response, nextToken *ClientToken, failure error) {
	return c.doResourceWithRefresh(ctx, req, origin, token, c.Refresh)
}

// DoResourceWithRefreshFunc is DoResourceWithRefresh with the refresh exchange
// supplied by the caller, such as one that passes the session's ID token in
// RefreshExchangeOptions. An error from refresh, or a nil token, is returned
// with the original token and the request is not retried.
//
//	res, next, err := client.DoResourceWithRefreshFunc(ctx, req, origin, token, func(ctx context.Context, refresh string) (*oauth2.ClientToken, error) {
//		exchange, err := client.RefreshWithOptions(ctx, refresh, oauth2.RefreshExchangeOptions{IDToken: session.IDToken})
//		if err != nil {
//			return nil, err
//		}
//		return exchange.Token, nil
//	})
func (c *DirectClient) DoResourceWithRefreshFunc(ctx context.Context, req *http.Request, origin string, token *ClientToken, refresh func(ctx context.Context, refreshToken string) (*ClientToken, error)) (response *http.Response, nextToken *ClientToken, failure error) {
	return c.doResourceWithRefresh(ctx, req, origin, token, refresh)
}

func (c *DirectClient) doResourceWithRefresh(ctx context.Context, req *http.Request, origin string, token *ClientToken, refresh func(context.Context, string) (*ClientToken, error)) (response *http.Response, nextToken *ClientToken, failure error) {
	defer finishClientExchange(ctx, &failure)
	if refresh == nil {
		return nil, token, errors.New("missing refresh function")
	}
	res, err := c.DoResource(ctx, req, origin, token)
	if err != nil {
		return nil, token, err
	}
	if res.StatusCode != 401 || token.RefreshToken.IsEmpty() || !reportsInvalidToken(res.Header.Values("WWW-Authenticate"), token.TokenType) || (req.Body != nil && req.Body != http.NoBody && req.GetBody == nil) {
		return res, token, nil
	}
	res.Body.Close()
	retry := req.Clone(ctx)
	if req.GetBody != nil {
		retry.Body, err = req.GetBody()
		if err != nil {
			return nil, token, err
		}
	}
	rotated, err := refresh(ctx, token.RefreshToken.Expose())
	if err == nil && rotated == nil {
		err = errors.New("refresh returned no token")
	}
	if err != nil {
		if retry.Body != nil {
			retry.Body.Close()
		}
		return nil, token, err
	}
	res, err = c.DoResource(ctx, retry, origin, rotated)
	return res, rotated, err
}

// Split only outside quoted strings, so challenge descriptions cannot be
// mistaken for authentication parameters or new challenges.
func reportsInvalidToken(headers []string, scheme string) bool {
	return reportsChallengeError(headers, scheme, "invalid_token")
}
func reportsChallengeError(headers []string, scheme, code string) bool {
	for _, line := range headers {
		active := false
		for len(line) > 0 {
			n := 0
			quoted, escaped := false, false
			for ; n < len(line); n++ {
				b := line[n]
				if escaped {
					escaped = false
					continue
				}
				if quoted && b == '\\' {
					escaped = true
					continue
				}
				if b == '"' {
					quoted = !quoted
				}
				if b == ',' && !quoted {
					break
				}
			}
			if quoted {
				break
			}
			field := strings.TrimSpace(line[:n])
			if n == len(line) {
				line = ""
			} else {
				line = line[n+1:]
			}
			i := strings.IndexAny(field, " \t=")
			if i < 0 {
				active = false
				continue
			}
			name := field[:i]
			rest := strings.TrimSpace(field[i:])
			if !strings.HasPrefix(rest, "=") {
				active = strings.EqualFold(name, scheme)
				field = rest
			}
			k, v, ok := strings.Cut(field, "=")
			if ok && active && strings.EqualFold(strings.TrimSpace(k), "error") {
				v = strings.TrimSpace(v)
				if v == code || v == `"`+code+`"` {
					return true
				}
			}
		}
	}
	return false
}
