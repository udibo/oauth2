package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// ClientSessionState contains browser-visible state. Its zero value is signed out.
type ClientSessionState struct {
	IsAuthenticated  bool
	User             map[string]json.RawMessage
	SessionExpiresIn *float64
	LogoutURL        string
}

// ApplicationClient is the application-facing surface shared by a direct
// session and a BFF client. BeginLogin and BeginLogout return navigation URLs.
type ApplicationClient interface {
	BeginLogin(context.Context, string) (string, error)
	BeginLogout(context.Context, string) (string, error)
	GetSession(context.Context) (ClientSessionState, error)
	RenewSession(context.Context) (ClientSessionState, error)
	GetUser(context.Context) (map[string]json.RawMessage, error)
	Do(context.Context, *http.Request) (*http.Response, error)
	Subscribe(func(ClientEvent)) func()
}

// DirectApplicationClient binds a single user's session to a registered login
// redirect and trusted resource origin. Complete a login with CallbackResult.
type DirectApplicationClient struct {
	*ClientSession
	login  LoginOptions
	origin string
}

// ApplicationClient binds this session to one login redirect and the trusted
// origin of the application's resource server. It refuses an unsafe redirect
// URI, an unsafe resource origin, or reserved authorization parameters in
// login.Extra.
func (s *ClientSession) ApplicationClient(login LoginOptions, resourceOrigin string) (*DirectApplicationClient, error) {
	if s == nil || s.client == nil {
		return nil, errors.New("missing direct client session")
	}
	if err := safeRedirectURI(login.RedirectURI, s.client.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	origin, err := resourceDPoPOrigin(resourceOrigin)
	if err != nil {
		return nil, err
	}
	if err = safeEndpoint(origin, s.client.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	if err = checkAuthorizationParams(login.Extra); err != nil {
		return nil, err
	}
	login.Extra = maps.Clone(login.Extra)
	return &DirectApplicationClient{s, login, origin}, nil
}

// BeginLogin starts an authorization request and returns the URL to send the
// browser to. returnTo is kept with the request for after the callback.
func (c *DirectApplicationClient) BeginLogin(ctx context.Context, returnTo string) (string, error) {
	return c.authorize(ctx, c.login, returnTo)
}

// BeginLogout ends the local session and returns the issuer's end-session URL,
// or an empty string when there is nowhere to redirect. returnTo must stay on
// the login redirect's origin.
func (c *DirectApplicationClient) BeginLogout(ctx context.Context, returnTo string) (string, error) {
	redirect := ""
	if returnTo != "" {
		base, _ := url.Parse(c.login.RedirectURI)
		v, e := base.Parse(returnTo)
		if e != nil || v.Scheme != base.Scheme || v.Host != base.Host || v.User != nil || strings.Contains(returnTo, "\\") {
			return "", errors.New("logout continuation outside the application origin")
		}
		redirect = v.String()
		if e = safeRedirectURI(redirect, c.client.options.AllowLoopbackHTTP); e != nil {
			return "", e
		}
	}
	old, err := c.end(ctx)
	if err != nil {
		return "", err
	}
	hint := ""
	if old != nil {
		hint = old.IDToken.Expose()
	}
	if redirect == "" && c.client.options.EndSessionEndpoint == "" && c.client.options.Issuer == "" {
		return "", nil
	}
	return c.client.EndSessionURL(ctx, redirect, hint)
}

// Do sends r to the bound resource origin with the session's access token,
// adding a DPoP proof when the token is sender-constrained.
func (c *DirectApplicationClient) Do(ctx context.Context, r *http.Request) (*http.Response, error) {
	return c.DoResource(ctx, r, c.origin)
}

// GetSession reports whether a user is signed in, how long the access token has
// left, and the user's claims from the ID token or the UserInfo endpoint.
func (c *DirectApplicationClient) GetSession(ctx context.Context) (ClientSessionState, error) {
	var state ClientSessionState
	tok, err := c.ReadToken(ctx)
	if err != nil || tok == nil {
		return state, err
	}
	if tok.AccessToken.IsEmpty() && tok.RefreshToken.IsEmpty() {
		return state, nil
	}
	if tok.AccessToken.IsEmpty() {
		state.IsAuthenticated = true
		state.SessionExpiresIn = new(float64(0))
		return state, nil
	}
	if tok.ExpiresAt != nil {
		seconds := tok.ExpiresAt.Sub(c.client.options.Clock()).Seconds()
		if seconds <= 0 {
			if !tok.RefreshToken.IsEmpty() {
				state.IsAuthenticated = true
				state.SessionExpiresIn = new(float64(0))
			}
			return state, nil
		}
		state.SessionExpiresIn = &seconds
	}
	if !tok.IDToken.IsEmpty() {
		state.User, err = c.client.VerifyIDToken(ctx, tok, "")
	} else if c.client.options.UserInfoEndpoint != "" {
		state.User, err = c.client.UserInfo(ctx, tok, "")
	} else if c.client.options.Issuer != "" && tok.Scope.Has("openid") {
		var doc map[string]json.RawMessage
		doc, err = c.client.Discover(ctx)
		if err == nil && memberString(doc, "userinfo_endpoint") != "" {
			state.User, err = c.client.UserInfo(ctx, tok, "")
		}
	}
	if err != nil {
		return ClientSessionState{}, err
	}
	state.IsAuthenticated = true
	return state, nil
}

// GetUser returns the signed-in user's claims, or nil when no user is signed
// in.
func (c *DirectApplicationClient) GetUser(ctx context.Context) (map[string]json.RawMessage, error) {
	s, e := c.GetSession(ctx)
	return s.User, e
}

// RenewSession refreshes the stored tokens when a refresh token is held and
// returns the resulting session state.
func (c *DirectApplicationClient) RenewSession(ctx context.Context) (ClientSessionState, error) {
	tok, e := c.ReadToken(ctx)
	if e != nil {
		return ClientSessionState{}, e
	}
	if tok != nil && !tok.RefreshToken.IsEmpty() {
		if _, e = c.Refresh(ctx, Scope{}); e != nil {
			return ClientSessionState{}, e
		}
	}
	return c.GetSession(ctx)
}

var _ ApplicationClient = (*DirectApplicationClient)(nil)
