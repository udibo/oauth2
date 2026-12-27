package oauth2

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DelegatedTokenOptions selects a single trusted resource origin and the
// permissions requested for this operation. Set ResourceOrigin from trusted
// configuration, independently of any URL supplied by the incoming request.
type DelegatedTokenOptions struct {
	SubjectToken   Secret
	ResourceOrigin string
	Scope          Scope
}

// DelegatedClient authorizes requests at one origin on behalf of one subject.
// Use it only for the lifetime of the incoming operation. It owns no session.
type DelegatedClient struct {
	client *DirectClient
	token  *ClientToken
	origin string
}

// Format hides the bound credential and its client configuration.
func (*DelegatedClient) Format(f fmt.State, verb rune) { fmt.Fprint(f, SecretPlaceholder) }

// ExchangeDelegatedToken exchanges a subject access token under RFC 8693.
// Configure the DirectClient with confidential authentication and a DPoP key.
// The returned client uses that same key for the resource request. It never
// refreshes the credential or updates the user's stored tokens.
func (c *DirectClient) ExchangeDelegatedToken(ctx context.Context, o DelegatedTokenOptions) (result *DelegatedClient, failure error) {
	defer finishClientExchange(ctx, &failure)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.options.ClientSecret.IsEmpty() || c.options.DPoPKey == nil {
		return nil, upstreamError("invalid_client", "delegation requires confidential authentication and DPoP", nil)
	}
	if o.SubjectToken.IsEmpty() || o.Scope.Len() == 0 {
		return nil, upstreamError("invalid_request", "delegation requires a subject token and scope", nil)
	}
	origin, err := url.Parse(o.ResourceOrigin)
	if err != nil || safeEndpoint(o.ResourceOrigin, c.options.AllowLoopbackHTTP) != nil || origin.RawQuery != "" || origin.ForceQuery || (origin.Path != "" && origin.Path != "/") || origin.RawPath != "" {
		return nil, upstreamError("invalid_target", "delegation requires a resource origin", nil)
	}
	endpoint, err := c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	issued, err := c.exchangeResult(ctx, endpoint, url.Values{
		"grant_type":           {string(TokenExchangeGrantType)},
		"subject_token_type":   {AccessTokenType},
		"subject_token":        {o.SubjectToken.Expose()},
		"requested_token_type": {AccessTokenType},
		"resource":             {o.ResourceOrigin},
		"scope":                {o.Scope.String()},
	})
	if err != nil {
		return nil, err
	}
	if memberString(issued.Raw, "issued_token_type") != AccessTokenType || !strings.EqualFold(issued.Token.TokenType, "DPoP") || !issued.Token.RefreshToken.IsEmpty() || !issued.Token.IDToken.IsEmpty() {
		return nil, upstreamError("server_error", "invalid delegated credential", nil)
	}
	if issued.Token.Scope.Present() && !o.Scope.Contains(issued.Token.Scope) {
		return nil, upstreamError("invalid_scope", "delegated permissions exceed the request", nil)
	}
	return &DelegatedClient{client: c, token: issued.Token, origin: o.ResourceOrigin}, nil
}

// Do sends a request only to the bound origin. It rejects redirects and
// retries a DPoP nonce challenge at most once, with a replayable body.
// The caller closes the body of a returned response and checks its status.
func (d *DelegatedClient) Do(ctx context.Context, r *http.Request) (*http.Response, error) {
	if d == nil || d.client == nil || r == nil || r.URL == nil || r.URL.Opaque != "" || r.RequestURI != "" {
		return nil, upstreamError("invalid_request", "invalid delegated request", nil)
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "DPoP") || strings.EqualFold(name, "Host") {
			return nil, upstreamError("invalid_request", "delegated request must omit credential and host headers", nil)
		}
	}
	response, err := d.client.DoResource(ctx, r, d.origin, d.token)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		response.Body.Close()
		return nil, upstreamError("invalid_target", "delegated resource returned a redirect", nil)
	}
	response.Request = r
	return response, nil
}
