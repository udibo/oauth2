package external

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// TokenResult is a provider's token response. Raw holds every member, including
// tokens, so treat it as secret.
type TokenResult struct {
	AccessToken oauth2.Secret
	Raw         map[string]json.RawMessage
}

// ProfileMapper turns a provider's user info and token response into a Profile.
type ProfileMapper func(context.Context, map[string]json.RawMessage, TokenResult) (*Profile, error)

// OAuth2Options configures a generic OAuth 2.0 provider. Every endpoint must be
// HTTPS, and MapProfile is required.
type OAuth2Options struct {
	ID, DisplayName                                        string
	AuthorizationEndpoint, TokenEndpoint, UserInfoEndpoint string
	ClientID                                               string
	ClientSecret                                           oauth2.Secret
	// TokenEndpointAuthMethod is how the client secret reaches the token
	// endpoint: oauth2.AuthClientSecretPost (the default) or
	// oauth2.AuthClientSecretBasic, for a provider that reads it only from an
	// HTTP Basic header.
	TokenEndpointAuthMethod oauth2.ClientAuthMethod
	DefaultScopes           []string
	ScopeSeparator          string
	UsesPKCE                bool
	AuthorizationParams     map[string]string
	Issuer                  string
	RequireIssuer           bool
	MapProfile              ProfileMapper
	Transport               http.RoundTripper
}

// checkAuthMethod refuses a method that sends no secret, or one named without
// a secret to send.
func checkAuthMethod(provider string, method oauth2.ClientAuthMethod, secret oauth2.Secret) error {
	if method != oauth2.AuthClientSecretBasic && method != oauth2.AuthClientSecretPost {
		return &Error{provider, Configuration, "TokenEndpointAuthMethod must be client_secret_basic or client_secret_post"}
	}
	if secret.IsEmpty() {
		return &Error{provider, Configuration, "TokenEndpointAuthMethod needs a client secret"}
	}
	return nil
}

func providerHTTP(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type oauthProvider struct {
	o    OAuth2Options
	http *http.Client
}

// NewOAuth2Provider checks o and returns a provider.
func NewOAuth2Provider(o OAuth2Options) (Provider, error) {
	if o.ID == "" || o.ClientID == "" || o.ClientSecret.IsEmpty() || o.MapProfile == nil || !providerURL(o.AuthorizationEndpoint) || !providerURL(o.TokenEndpoint) ||
		o.UserInfoEndpoint != "" && !providerURL(o.UserInfoEndpoint) || o.Issuer != "" && !providerURL(o.Issuer) || o.RequireIssuer && o.Issuer == "" {
		return nil, &Error{o.ID, Configuration, "invalid OAuth provider endpoints, credentials, issuer policy or profile mapper"}
	}
	if o.TokenEndpointAuthMethod == "" {
		o.TokenEndpointAuthMethod = oauth2.AuthClientSecretPost
	}
	if err := checkAuthMethod(o.ID, o.TokenEndpointAuthMethod, o.ClientSecret); err != nil {
		return nil, err
	}
	u, _ := url.Parse(o.AuthorizationEndpoint)
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, &Error{o.ID, Configuration, "invalid authorization endpoint query"}
	}
	for _, key := range []string{"client_secret", "code_verifier", "access_token", "code_challenge", "code_challenge_method", "nonce"} {
		_, extra := o.AuthorizationParams[key]
		if q.Has(key) || extra {
			return nil, &Error{o.ID, Configuration, "authorization endpoint parameters contain a credential or a reserved binding"}
		}
	}
	if o.ScopeSeparator == "" {
		o.ScopeSeparator = " "
	}
	o.AuthorizationParams = maps.Clone(o.AuthorizationParams)
	o.DefaultScopes = slices.Clone(o.DefaultScopes)
	return &oauthProvider{o: o, http: providerHTTP(o.Transport)}, nil
}
func (p *oauthProvider) Info() ProviderInfo {
	return ProviderInfo{ID: p.o.ID, DisplayName: p.o.DisplayName, DefaultScopes: slices.Clone(p.o.DefaultScopes), UsesPKCE: p.o.UsesPKCE}
}
func (p *oauthProvider) AuthorizationURL(ctx context.Context, in AuthorizationInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !callbackURL(in.RedirectURI) || in.State == "" || (p.o.UsesPKCE && in.CodeChallenge == "") {
		return "", &Error{p.o.ID, Configuration, "missing callback URI, state or S256 binding"}
	}
	u, _ := url.Parse(p.o.AuthorizationEndpoint)
	q := u.Query()
	for k, v := range p.o.AuthorizationParams {
		q.Set(k, v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", p.o.ClientID)
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("scope", strings.Join(in.Scopes, p.o.ScopeSeparator))
	q.Set("state", in.State)
	if in.CodeChallenge != "" {
		q.Set("code_challenge", in.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if in.Prompt != "" {
		q.Set("prompt", in.Prompt)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func readProviderResponse(ctx context.Context, client *http.Client, provider string, req *http.Request) ([]byte, int, error) {
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, &Error{provider, ProviderError, "provider request failed"}
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, res.StatusCode, &Error{provider, ProviderError, fmt.Sprintf("provider returned HTTP %d", res.StatusCode)}
	}
	const limit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(data) > limit {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, res.StatusCode, &Error{provider, ProviderError, "provider response was incomplete or exceeded 64 KiB"}
	}
	return data, res.StatusCode, nil
}

func (p *oauthProvider) request(ctx context.Context, req *http.Request) (map[string]json.RawMessage, error) {
	data, _, err := readProviderResponse(ctx, p.http, p.o.ID, req)
	if err != nil {
		return nil, err
	}
	fields, err := jsonobject.Decode(data)
	if err != nil || fields["error"] != nil {
		return nil, &Error{p.o.ID, ProviderError, "provider returned an invalid or unsuccessful response"}
	}
	return fields, nil
}

func stringField(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(fields[key], &value)
	return value
}

func (p *oauthProvider) FetchProfile(ctx context.Context, in ProfileInput) (*Profile, error) {
	if p.o.RequireIssuer && in.Issuer == nil || in.Issuer != nil && (p.o.Issuer == "" || *in.Issuer != p.o.Issuer) {
		return nil, &Error{p.o.ID, InvalidCallback, "response issuer does not match the provider"}
	}
	if in.Code.IsEmpty() || !callbackURL(in.RedirectURI) || p.o.UsesPKCE && !oauth2.ValidVerifier(in.CodeVerifier.Expose()) {
		return nil, &Error{p.o.ID, InvalidCallback, "callback lacks authorization code, redirect or required proof key"}
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {in.Code.Expose()}, "redirect_uri": {in.RedirectURI}}
	basic := p.o.TokenEndpointAuthMethod == oauth2.AuthClientSecretBasic
	if !basic {
		form.Set("client_id", p.o.ClientID)
		form.Set("client_secret", p.o.ClientSecret.Expose())
	}
	if !in.CodeVerifier.IsEmpty() {
		form.Set("code_verifier", in.CodeVerifier.Expose())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.o.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.Header.Set("Authorization", oauth2.BasicAuth(p.o.ClientID, p.o.ClientSecret.Expose()))
	}
	raw, err := p.request(ctx, req)
	if err != nil {
		return nil, err
	}
	access, err := oauth2.NewSecret(stringField(raw, "access_token"))
	if err != nil || access.IsEmpty() {
		return nil, &Error{p.o.ID, ProviderError, "provider returned no access token"}
	}
	token := TokenResult{AccessToken: access, Raw: raw}
	fields := raw
	if p.o.UserInfoEndpoint != "" {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, p.o.UserInfoEndpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
		fields, err = p.request(ctx, req)
		if err != nil {
			return nil, err
		}
	}
	result, err := p.o.MapProfile(ctx, fields, token)
	if err != nil {
		return nil, err
	}
	if result == nil || result.Subject == "" {
		return nil, &Error{p.o.ID, ProviderError, "provider profile has no stable subject"}
	}
	profile := *result
	profile.Provider = p.o.ID
	// Without a userinfo endpoint the input to the mapper is the token response.
	// Only the mapper decides which of its fields are safe to retain.
	if profile.Raw == nil && p.o.UserInfoEndpoint != "" {
		profile.Raw = fields
	}
	return &profile, nil
}
