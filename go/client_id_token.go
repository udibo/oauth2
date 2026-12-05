package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// ErrInvalidIDToken identifies a malformed or unverifiable ID token.
var ErrInvalidIDToken = errors.New("invalid ID token")

// VerifyIDToken verifies a code-flow ID token before its claims are used for
// a session. It accepts issuer-signed ES256 and RS256 tokens addressed solely
// to this client. Pass the nonce sent at authorization, or "" if none was sent.
func (c *DirectClient) VerifyIDToken(ctx context.Context, token *ClientToken, nonce string) (result map[string]json.RawMessage, failure error) {
	defer finishClientExchange(ctx, &failure)
	if token == nil || token.IDToken == "" || c.options.Issuer == "" {
		return nil, ErrInvalidIDToken
	}
	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	issuer := memberString(doc, "issuer")
	keys := memberString(doc, "jwks_uri")
	if err := safeEndpoint(keys, c.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	reader := JWKSTokenReader{options: JWKSOptions{Issuer: issuer, JWKSURL: keys, Algorithms: []string{"ES256", "RS256"}}, http: c, keys: c.idKeys}
	payload, err := reader.verifyJWT(ctx, token.IDToken, "", "jwt", "application/jwt")
	if err != nil {
		return nil, err
	}
	claims, err := readMembers(payload)
	if err != nil || memberString(claims, "iss") != issuer || memberString(claims, "sub") == "" || !singleAudience(claims["aud"], c.options.ClientID) {
		return nil, ErrInvalidIDToken
	}
	if claims["azp"] != nil && memberString(claims, "azp") != c.options.ClientID {
		return nil, ErrInvalidIDToken
	}
	if nonce != "" || claims["nonce"] != nil {
		if nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(memberString(claims, "nonce"))) != 1 {
			return nil, ErrInvalidIDToken
		}
	}
	now := time.Unix(c.options.Clock().Unix(), 0)
	issued, ok := numericDate(claims["iat"])
	exp, okExp := numericDate(claims["exp"])
	if !ok || !okExp || issued.After(now) || !exp.After(issued) || !now.Before(exp) {
		return nil, ErrInvalidIDToken
	}
	if raw := claims["nbf"]; raw != nil {
		nbf, ok := numericDate(raw)
		if !ok || nbf.After(now) {
			return nil, ErrInvalidIDToken
		}
	}
	if claims["at_hash"] != nil {
		digest := sha256.Sum256([]byte(token.AccessToken))
		expected := base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
		if token.AccessToken == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(memberString(claims, "at_hash"))) != 1 {
			return nil, ErrInvalidIDToken
		}
	}
	return claims, nil
}
func singleAudience(raw json.RawMessage, client string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return client == one
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && len(many) == 1 && many[0] == client
}
