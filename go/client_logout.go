package oauth2

import (
	"context"
	"errors"
	"net/url"
)

// EndSessionURL builds the issuer's RP-initiated logout URL for an
// application-selected, registered post-logout redirect. If the issuer has
// no end-session endpoint it returns the local redirect.
func (c *DirectClient) EndSessionURL(ctx context.Context, redirectURI, idTokenHint string) (result string, failure error) {
	defer finishClientExchange(ctx, &failure)
	if err := safeRedirectURI(redirectURI, c.options.AllowLoopbackHTTP); redirectURI != "" && err != nil {
		return "", err
	}
	target := c.options.EndSessionEndpoint
	if target == "" {
		doc, err := c.Discover(ctx)
		if err != nil {
			return "", err
		}
		target = memberString(doc, "end_session_endpoint")
	}
	if target == "" {
		return redirectURI, nil
	}
	if err := safeEndpoint(target, c.options.AllowLoopbackHTTP); err != nil {
		return "", err
	}
	issuer, err := url.Parse(c.options.Issuer)
	if err != nil {
		return "", err
	}
	endpoint, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	if c.options.EndSessionEndpoint == "" && (endpoint.Scheme != issuer.Scheme || endpoint.Host != issuer.Host) {
		return "", errors.New("end-session endpoint must use the issuer origin")
	}
	query, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return "", err
	}
	query.Set("client_id", c.options.ClientID)
	query.Del("post_logout_redirect_uri")
	if redirectURI != "" {
		query.Set("post_logout_redirect_uri", redirectURI)
	}
	query.Del("id_token_hint")
	if idTokenHint != "" {
		query.Set("id_token_hint", idTokenHint)
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}
