package external

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// AppleOptions configures Sign in with Apple for a web Services ID.
type AppleOptions struct {
	AppleClientSecretOptions
	Scopes []string
	// ClientSecret overrides the cached ES256 assertion factory.
	ClientSecret AppleClientSecretFactory
	Transport    http.RoundTripper
	// ClockTolerance is the leeway on the ID token's exp, iat and nbf. Zero
	// selects oauth2.DefaultIDTokenClockTolerance.
	ClockTolerance time.Duration
}

type appleProvider struct {
	clientID string
	scopes   []string
	secret   AppleClientSecretFactory
	http     *http.Client
	verifier *oauth2.DirectClient
}

// NewAppleProvider returns a Sign in with Apple provider. It checks the client
// ID and builds the client secret factory at startup.
func NewAppleProvider(o AppleOptions) (Provider, error) {
	if o.Clock == nil || o.ClientID == "" || strings.TrimSpace(o.ClientID) != o.ClientID {
		return nil, &Error{"apple", Configuration, "set the Services ID and clock"}
	}
	secret := o.ClientSecret
	if secret == nil {
		var err error
		secret, err = NewAppleClientSecretFactory(o.AppleClientSecretOptions)
		if err != nil {
			return nil, err
		}
	}
	scopes := slices.Clone(o.Scopes)
	if scopes == nil {
		scopes = []string{"name", "email"}
	}
	client := providerHTTP(o.Transport)
	verifier, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: AppleAudience, ClientID: o.ClientID, Clock: o.Clock, HTTPClient: client, IDTokenAlgorithms: []string{"RS256"}, IDTokenClockTolerance: o.ClockTolerance, IDTokenKeys: &oauth2.IDTokenKeySet{URL: AppleAudience + "/auth/keys", TTL: time.Hour, RequireKeyID: true, RefreshUnknownKey: true}})
	if err != nil {
		return nil, err
	}
	return &appleProvider{clientID: o.ClientID, scopes: scopes, secret: secret, http: client, verifier: verifier}, nil
}

func (p *appleProvider) Info() ProviderInfo {
	return ProviderInfo{ID: "apple", DisplayName: "Apple", DefaultScopes: slices.Clone(p.scopes), UsesNonce: true}
}

func (p *appleProvider) AuthorizationURL(ctx context.Context, in AuthorizationInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !callbackURL(in.RedirectURI) || in.State == "" || in.Nonce == "" {
		return "", &Error{"apple", Configuration, "authorization requires an HTTPS or loopback callback, state and nonce"}
	}
	q := url.Values{"response_type": {"code"}, "client_id": {p.clientID}, "redirect_uri": {in.RedirectURI}, "state": {in.State}, "nonce": {in.Nonce}, "scope": {strings.Join(in.Scopes, " ")}}
	if len(in.Scopes) > 0 {
		q.Set("response_mode", "form_post")
	}
	return AppleAudience + "/auth/authorize?" + q.Encode(), nil
}

func (p *appleProvider) FetchProfile(ctx context.Context, in ProfileInput) (*Profile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if in.Issuer != nil && *in.Issuer != AppleAudience || in.Code.IsEmpty() || in.Nonce == "" || !callbackURL(in.RedirectURI) {
		return nil, &Error{"apple", InvalidCallback, "missing or mismatched callback binding"}
	}
	secret, err := p.secret(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil || secret == "" {
		return nil, &Error{"apple", Configuration, "could not obtain client assertion"}
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {in.Code.Expose()}, "redirect_uri": {in.RedirectURI}, "client_id": {p.clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, AppleAudience+"/auth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, _, err := readProviderResponse(ctx, p.http, "apple", req)
	if err != nil {
		return nil, err
	}
	fields, err := jsonobject.Decode(data)
	if err != nil || fields["error"] != nil || stringField(fields, "id_token") == "" {
		return nil, &Error{"apple", ProviderError, "invalid token endpoint response"}
	}
	id, err := oauth2.NewSecret(stringField(fields, "id_token"))
	if err != nil {
		return nil, &Error{"apple", ProviderError, "invalid token endpoint response"}
	}
	access, err := oauth2.NewSecret(stringField(fields, "access_token"))
	if err != nil {
		return nil, &Error{"apple", ProviderError, "invalid token endpoint response"}
	}
	token := oauth2.ClientToken{IDToken: id, AccessToken: access}
	claims, err := p.verifier.VerifyIDTokenWithAudiencePolicy(ctx, &token, in.Nonce, oauth2.ConditionalAuthorizedParty)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, oauth2.ErrIDTokenNonce) {
		return nil, &Error{"apple", NonceMismatch, "identity token nonce does not match the browser's attempt"}
	}
	if err != nil {
		return nil, &Error{"apple", ProviderError, "identity token verification failed"}
	}
	verified := string(claims["email_verified"]) == "true" || stringField(claims, "email_verified") == "true"
	return &Profile{Provider: "apple", Subject: stringField(claims, "sub"), Email: stringField(claims, "email"), EmailVerified: verified, Raw: claims}, nil
}
