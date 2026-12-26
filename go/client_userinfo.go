package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// UserInfo fetches the configured or discovered OIDC UserInfo endpoint. When
// an ID token is present, its verified subject must match the UserInfo subject.
// Supply the original authorization nonce when one was requested.
func (c *DirectClient) UserInfo(ctx context.Context, token *ClientToken, nonce string) (result map[string]json.RawMessage, failure error) {
	return c.UserInfoWithAudiencePolicy(ctx, token, nonce, SoleAudience)
}

// UserInfoWithAudiencePolicy is UserInfo with an explicit ID token audience
// policy. Use ConditionalAuthorizedParty only for trusted additional audiences.
// It requires the client in aud and a matching azp for multiple audiences.
// UserInfo never accepts AudienceOnly.
func (c *DirectClient) UserInfoWithAudiencePolicy(ctx context.Context, token *ClientToken, nonce string, policy IDTokenAudiencePolicy) (result map[string]json.RawMessage, failure error) {
	if policy != SoleAudience && policy != ConditionalAuthorizedParty {
		return nil, errors.New("UserInfo requires SoleAudience or ConditionalAuthorizedParty and cannot ignore azp")
	}
	defer finishClientExchange(ctx, &failure)
	if token == nil || token.AccessToken.IsEmpty() {
		return nil, errors.New("UserInfo requires an access token")
	}
	subject := ""
	if !token.IDToken.IsEmpty() || nonce != "" {
		claims, err := c.VerifyIDTokenWithAudiencePolicy(ctx, token, nonce, policy)
		if err != nil {
			return nil, err
		}
		subject = memberString(claims, "sub")
	}
	endpoint, err := c.endpoint(ctx, "userinfo_endpoint", c.options.UserInfoEndpoint)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.DoResource(ctx, req, u.Scheme+"://"+u.Host, token)
	if err != nil {
		return nil, err
	}
	body, err := readLimitedResponse(resp, 262144)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("UserInfo returned HTTP %d", resp.StatusCode)
	}
	claims, err := readMembers(body)
	if err != nil {
		return nil, err
	}
	got := memberString(claims, "sub")
	if got == "" || subject != "" && got != subject {
		return nil, errors.New("invalid UserInfo subject")
	}
	return claims, nil
}
