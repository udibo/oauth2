package external

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
	"github.com/udibo/oauth2/go/internal/microsoft"
)

// MicrosoftOptions configures Microsoft v2 sign-in for common, organizations
// or a single Entra directory GUID.
type MicrosoftOptions struct {
	Audience, ClientID string
	ClientSecret       oauth2.Secret
	Scopes             []string
	Clock              oauth2.Clock
	ClockTolerance     time.Duration
	DiscoveryCache     oauth2.DiscoveryCache
	Transport          http.RoundTripper
}

type microsoftProvider struct {
	o        MicrosoftOptions
	http     *http.Client
	mu       sync.Mutex
	jwks     string
	verifier *oauth2.DirectClient
}

// NewMicrosoftProvider binds the subject to the directory and object IDs.
// Microsoft email claims are unverified, including when xms_edov is true.
func NewMicrosoftProvider(o MicrosoftOptions) (Provider, error) {
	if !microsoft.ValidAudience(o.Audience) || o.Clock == nil || o.ClockTolerance < 0 || o.ClientID == "" || o.ClientSecret.IsEmpty() {
		return nil, &Error{"microsoft", Configuration, "set a valid Microsoft audience, client credentials, clock and nonnegative tolerance"}
	}
	o.Audience = strings.ToLower(o.Audience)
	if o.Scopes == nil {
		o.Scopes = []string{"openid", "email", "profile"}
	} else {
		o.Scopes = slices.Clone(o.Scopes)
	}
	if o.DiscoveryCache == nil {
		o.DiscoveryCache = oauth2.NewMemoryDiscoveryCache(o.Clock, time.Hour, 1)
	}
	return &microsoftProvider{o: o, http: providerHTTP(o.Transport)}, nil
}

func (p *microsoftProvider) Info() ProviderInfo {
	return ProviderInfo{ID: "microsoft", DisplayName: "Microsoft", DefaultScopes: slices.Clone(p.o.Scopes), UsesNonce: true, UsesPKCE: true}
}

func (p *microsoftProvider) metadata(ctx context.Context) (map[string]json.RawMessage, error) {
	authority := microsoft.Issuer(p.o.Audience)
	expected := microsoft.Template
	if microsoft.GUID(p.o.Audience) {
		expected = authority
	}
	invalid := &Error{"microsoft", Configuration, "invalid Microsoft discovery document"}
	parse := func(data []byte) (map[string]json.RawMessage, error) {
		doc, err := jsonobject.Decode(data)
		if err != nil || stringField(doc, "issuer") != expected {
			return nil, invalid
		}
		for _, name := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
			if !httpsURL(stringField(doc, name)) {
				return nil, invalid
			}
		}
		return doc, nil
	}
	entry, err := p.o.DiscoveryCache.Resolve(ctx, authority+"#microsoft", func(ctx context.Context) (json.RawMessage, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, authority+"/.well-known/openid-configuration", nil)
		if err != nil {
			return nil, err
		}
		data, _, err := readProviderResponse(ctx, p.http, "microsoft", req)
		if err != nil {
			return nil, err
		}
		if _, err = parse(data); err != nil {
			return nil, err
		}
		return data, nil
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, invalid
	}
	return parse(entry.Metadata)
}

func (p *microsoftProvider) AuthorizationURL(ctx context.Context, in AuthorizationInput) (string, error) {
	if in.State == "" || in.Nonce == "" || in.CodeChallenge == "" || !callbackURL(in.RedirectURI) {
		return "", &Error{"microsoft", Configuration, "authorization requires callback, state, nonce and S256 challenge"}
	}
	doc, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	return oidcAuthorizationURL("microsoft", p.o.ClientID, stringField(doc, "authorization_endpoint"), in)
}

// Reuse cached keys only while discovery points to the same key set.
func (p *microsoftProvider) client(jwks string) (*oauth2.DirectClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.jwks == jwks {
		return p.verifier, nil
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: microsoft.Issuer(p.o.Audience), ClientID: p.o.ClientID, Clock: p.o.Clock, HTTPClient: p.http, IDTokenClockTolerance: p.o.ClockTolerance, IDTokenKeys: &oauth2.IDTokenKeySet{URL: jwks, RequireKeyID: true, RefreshUnknownKey: true}})
	if err != nil {
		return nil, &Error{"microsoft", Configuration, "invalid Microsoft client settings"}
	}
	p.verifier, p.jwks = c, jwks
	return c, nil
}

func (p *microsoftProvider) FetchProfile(ctx context.Context, in ProfileInput) (*Profile, error) {
	doc, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	invalid := &Error{"microsoft", InvalidCallback, "missing or mismatched callback binding"}
	if in.Code.IsEmpty() || in.Nonce == "" || !callbackURL(in.RedirectURI) || !oauth2.ValidVerifier(in.CodeVerifier.Expose()) {
		return nil, invalid
	}
	if in.Issuer == nil {
		if string(doc["authorization_response_iss_parameter_supported"]) == "true" {
			return nil, invalid
		}
	} else if !microsoft.Allows(p.o.Audience, microsoft.Directory(*in.Issuer)) {
		return nil, invalid
	}
	verifier, err := p.client(stringField(doc, "jwks_uri"))
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {in.Code.Expose()}, "redirect_uri": {in.RedirectURI}, "client_id": {p.o.ClientID}, "client_secret": {p.o.ClientSecret.Expose()}, "code_verifier": {in.CodeVerifier.Expose()}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stringField(doc, "token_endpoint"), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &Error{"microsoft", Configuration, "invalid token endpoint"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, _, err := readProviderResponse(ctx, p.http, "microsoft", req)
	if err != nil {
		return nil, err
	}
	refused := &Error{"microsoft", ProviderError, "invalid Microsoft token response"}
	fields, err := jsonobject.Decode(data)
	if err != nil || fields["error"] != nil {
		return nil, refused
	}
	id, err := oauth2.NewSecret(stringField(fields, "id_token"))
	if err != nil || id.IsEmpty() {
		return nil, refused
	}
	access, err := oauth2.NewSecret(stringField(fields, "access_token"))
	if err != nil {
		return nil, refused
	}
	claims, err := verifier.VerifyMicrosoftIDToken(ctx, &oauth2.ClientToken{IDToken: id, AccessToken: access}, in.Nonce)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, oauth2.ErrIDTokenNonce) {
		return nil, &Error{"microsoft", NonceMismatch, "ID token nonce mismatch"}
	}
	if err != nil {
		return nil, refused
	}
	if in.Issuer != nil && *in.Issuer != stringField(claims, "iss") {
		return nil, invalid
	}
	oid := stringField(claims, "oid")
	if !microsoft.GUID(oid) {
		return nil, refused
	}
	return &Profile{Provider: "microsoft", Subject: strings.ToLower(stringField(claims, "tid") + ":" + oid), Email: stringField(claims, "email"), Name: stringField(claims, "name"), GivenName: stringField(claims, "given_name"), FamilyName: stringField(claims, "family_name"), Raw: claims}, nil
}
