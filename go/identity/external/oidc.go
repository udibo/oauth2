package external

import (
	"context"
	"encoding/json"
	"errors"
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

// OIDCOptions configures an OpenID Connect provider found by discovery from
// Issuer.
type OIDCOptions struct {
	ID, DisplayName, Issuer, ClientID string
	ClientSecret                      oauth2.Secret
	// TokenEndpointAuthMethod is how ClientSecret reaches the token endpoint:
	// oauth2.AuthClientSecretBasic (the default) or oauth2.AuthClientSecretPost,
	// for a provider that refuses HTTP Basic. It needs a ClientSecret.
	TokenEndpointAuthMethod oauth2.ClientAuthMethod
	Scopes                  []string
	Clock                   oauth2.Clock
	DiscoveryCache          oauth2.DiscoveryCache
	Transport               http.RoundTripper
	// AllowCrossClientIdentity ignores azp while still checking the signature,
	// issuer and audience. It supports providers with multiple related clients.
	AllowCrossClientIdentity bool
	// ClockTolerance is the leeway on the ID token's exp, iat and nbf. Zero
	// selects oauth2.DefaultIDTokenClockTolerance.
	ClockTolerance time.Duration
}

type oidcProvider struct {
	o      OIDCOptions
	client *oauth2.DirectClient
}

// NewOIDCProvider requires an HTTPS issuer. It asks for openid, email and
// profile when Scopes is nil.
func NewOIDCProvider(o OIDCOptions) (Provider, error) {
	if o.ID == "" {
		o.ID = "oidc"
	}
	if o.DisplayName == "" {
		o.DisplayName = "OpenID Connect"
	}
	if o.Scopes == nil {
		o.Scopes = []string{"openid", "email", "profile"}
	} else {
		o.Scopes = slices.Clone(o.Scopes)
	}
	if !httpsURL(o.Issuer) {
		return nil, &Error{o.ID, Configuration, "configure an HTTPS OIDC issuer"}
	}
	if o.TokenEndpointAuthMethod != "" {
		if err := checkAuthMethod(o.ID, o.TokenEndpointAuthMethod, o.ClientSecret); err != nil {
			return nil, err
		}
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: o.Issuer, ClientID: o.ClientID, ClientSecret: o.ClientSecret, TokenEndpointAuthMethod: o.TokenEndpointAuthMethod, DiscoveryCache: o.DiscoveryCache, Clock: o.Clock, HTTPClient: &http.Client{Transport: o.Transport}, IDTokenClockTolerance: o.ClockTolerance})
	if err != nil {
		return nil, &Error{o.ID, Configuration, "invalid OIDC client configuration"}
	}
	return &oidcProvider{o: o, client: c}, nil
}

// GoogleOptions configures NewGoogleProvider.
type GoogleOptions struct {
	ClientID                 string
	ClientSecret             oauth2.Secret
	Scopes                   []string
	Clock                    oauth2.Clock
	DiscoveryCache           oauth2.DiscoveryCache
	Transport                http.RoundTripper
	AllowCrossClientIdentity bool
	ClockTolerance           time.Duration
}

// NewGoogleProvider returns an OpenID Connect provider for Google accounts.
func NewGoogleProvider(o GoogleOptions) (Provider, error) {
	return NewOIDCProvider(OIDCOptions{ID: "google", DisplayName: "Google", Issuer: "https://accounts.google.com", ClientID: o.ClientID, ClientSecret: o.ClientSecret, Scopes: o.Scopes,
		Clock: o.Clock, DiscoveryCache: o.DiscoveryCache, Transport: o.Transport, AllowCrossClientIdentity: o.AllowCrossClientIdentity, ClockTolerance: o.ClockTolerance})
}

func (p *oidcProvider) Info() ProviderInfo {
	return ProviderInfo{ID: p.o.ID, DisplayName: p.o.DisplayName, DefaultScopes: slices.Clone(p.o.Scopes), UsesNonce: true, UsesPKCE: true}
}

func (p *oidcProvider) metadata(ctx context.Context) (map[string]json.RawMessage, error) {
	doc, err := p.client.Discover(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || stringField(doc, "issuer") != p.o.Issuer {
		return nil, &Error{p.o.ID, Configuration, "OIDC discovery failed or returned a different issuer"}
	}
	return doc, nil
}
func (p *oidcProvider) AuthorizationURL(ctx context.Context, in AuthorizationInput) (string, error) {
	if in.State == "" || in.Nonce == "" || in.CodeChallenge == "" || !callbackURL(in.RedirectURI) {
		return "", &Error{p.o.ID, Configuration, "authorization requires callback, state, nonce and S256 challenge"}
	}
	doc, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	target := stringField(doc, "authorization_endpoint")
	return oidcAuthorizationURL(p.o.ID, p.o.ClientID, target, in)
}

func oidcAuthorizationURL(id, clientID, target string, in AuthorizationInput) (string, error) {
	if !httpsURL(target) {
		return "", &Error{id, Configuration, "issuer has no HTTPS authorization endpoint"}
	}
	u, _ := url.Parse(target)
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", &Error{id, Configuration, "invalid authorization endpoint query"}
	}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("scope", strings.Join(in.Scopes, " "))
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", in.CodeChallenge)
	q.Set("state", in.State)
	q.Set("nonce", in.Nonce)
	if in.Prompt != "" {
		q.Set("prompt", in.Prompt)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *oidcProvider) FetchProfile(ctx context.Context, in ProfileInput) (*Profile, error) {
	doc, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	requireIssuer := false
	if v := doc["authorization_response_iss_parameter_supported"]; v != nil && string(v) != "true" && string(v) != "false" {
		return nil, &Error{p.o.ID, Configuration, "invalid issuer response parameter metadata"}
	} else if v != nil {
		requireIssuer = string(v) == "true"
	}
	if in.Issuer != nil && *in.Issuer != p.o.Issuer || requireIssuer && in.Issuer == nil || in.Nonce == "" {
		return nil, &Error{p.o.ID, InvalidCallback, "missing or mismatched callback binding"}
	}
	token, err := p.client.ExchangeAuthorizationCode(ctx, in.Code.Expose(), in.RedirectURI, in.CodeVerifier.Expose())
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, &Error{p.o.ID, ProviderError, "OIDC token exchange failed"}
	}
	policy := oauth2.ConditionalAuthorizedParty
	if p.o.AllowCrossClientIdentity {
		policy = oauth2.AudienceOnly
	}
	claims, err := p.client.VerifyIDTokenWithAudiencePolicy(ctx, token, in.Nonce, policy)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, oauth2.ErrIDTokenNonce) {
		return nil, &Error{p.o.ID, NonceMismatch, "identity token nonce does not match the browser's attempt"}
	}
	if err != nil {
		return nil, &Error{p.o.ID, ProviderError, "identity token verification failed"}
	}
	if target := stringField(doc, "userinfo_endpoint"); target != "" {
		extra := p.userInfo(ctx, target, token)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if extra != nil {
			if extra["sub"] == nil || stringField(extra, "sub") != stringField(claims, "sub") {
				return nil, &Error{p.o.ID, ProviderError, "the UserInfo response describes another user"}
			}
			email, verified := extra["email"], extra["email_verified"]
			for _, k := range []string{"email", "email_verified", "iss", "aud", "azp", "exp", "iat", "nbf", "nonce", "sub", "at_hash", "auth_time", "acr", "amr", "sid", "events", "c_hash", "s_hash", "jti", "cnf", "sub_jwk", "__proto__", "constructor", "prototype"} {
				delete(extra, k)
			}
			maps.Copy(claims, extra)
			// email and email_verified come from one source as a pair
			// (external-email-pairing in spec/identity.yaml).
			if address := stringField(map[string]json.RawMessage{"email": email}, "email"); address != "" {
				if verified != nil {
					claims["email_verified"] = verified
				} else if address != stringField(claims, "email") {
					delete(claims, "email_verified")
				}
				claims["email"] = email
			}
		}
	}
	return &Profile{Provider: p.o.ID, Subject: stringField(claims, "sub"), Email: stringField(claims, "email"), EmailVerified: string(claims["email_verified"]) == "true",
		Name: stringField(claims, "name"), GivenName: stringField(claims, "given_name"), FamilyName: stringField(claims, "family_name"), Picture: stringField(claims, "picture"), Raw: claims}, nil
}

func (p *oidcProvider) userInfo(ctx context.Context, target string, token *oauth2.ClientToken) map[string]json.RawMessage {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	res, err := p.client.DoBearer(ctx, req, req.URL.Scheme+"://"+req.URL.Host, token)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	const limit = 64 * 1024
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil
	}
	obj, err := jsonobject.Decode(body)
	if err != nil || obj["error"] != nil {
		return nil
	}
	return obj
}
