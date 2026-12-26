package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/udibo/oauth2/go/internal/microsoft"
)

// ErrInvalidIDToken identifies a malformed or unverifiable ID token.
var ErrInvalidIDToken = errors.New("invalid ID token")

// ErrAuthenticationAge reports missing or unacceptable signed auth_time for a
// recorded max_age request. It also matches ErrInvalidIDToken.
var ErrAuthenticationAge = fmt.Errorf("%w: authentication age requirement failed", ErrInvalidIDToken)

// ErrIDTokenNonce identifies a verified token with a missing or mismatched nonce.
var ErrIDTokenNonce = fmt.Errorf("%w: nonce mismatch", ErrInvalidIDToken)

// IDTokenAudiencePolicy selects how an ID token's aud and azp claims are
// checked.
type IDTokenAudiencePolicy int

const (
	// SoleAudience requires a single audience and checks azp whenever present.
	SoleAudience IDTokenAudiencePolicy = iota
	// ConditionalAuthorizedParty requires matching azp for multi-audience tokens
	// and for any token with an azp claim.
	ConditionalAuthorizedParty
	// AudienceOnly allows cross-client identity at providers such as Google.
	// The client must still be an audience of the signed ID token.
	AudienceOnly
)

// validateIssuedIDToken verifies the signature of an ID token from a token
// response against the issuer's keys, then its iss, aud, iat, nbf and exp. A client
// without an issuer has nothing to verify it against and refuses it.
// VerifyIDToken applies the remaining claim rules before a session uses it.
func (c *DirectClient) validateIssuedIDToken(ctx context.Context, raw string, original Secret) error {
	if c.options.Issuer == "" || strings.ContainsAny(raw, "\r\n") {
		return ErrInvalidIDToken
	}
	payload, err := c.verifyIssuerJWT(ctx, raw, "", "jwt", "application/jwt")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidIDToken, err)
	}
	claims, err := readMembers(payload)
	now := time.Unix(c.options.Clock().Unix(), 0)
	if err != nil || memberString(claims, "iss") != c.options.Issuer ||
		!hasAudience(claims["aud"], c.options.ClientID) || JWTExpired(now, claims["exp"], c.options.IDTokenClockTolerance, true) {
		return ErrInvalidIDToken
	}
	latest := now.Add(c.options.IDTokenClockTolerance)
	issued, ok := numericDate(claims["iat"])
	if !ok || issued.After(latest) {
		return ErrInvalidIDToken
	}
	if raw := claims["nbf"]; raw != nil {
		if nbf, ok := numericDate(raw); !ok || nbf.After(latest) {
			return ErrInvalidIDToken
		}
	}
	if !original.IsEmpty() {
		held, err := unverifiedClaims(original.Expose())
		if err != nil || memberString(held, "iss") != memberString(claims, "iss") || memberString(held, "sub") == "" || memberString(held, "sub") != memberString(claims, "sub") {
			return ErrInvalidIDToken
		}
	}
	return nil
}

// VerifyIDToken verifies a code-flow ID token before its claims are used for
// a session. It accepts issuer-signed tokens addressed solely
// to this client. Pass the nonce sent at authorization, or "" if none was sent.
func (c *DirectClient) VerifyIDToken(ctx context.Context, token *ClientToken, nonce string) (map[string]json.RawMessage, error) {
	return c.VerifyIDTokenWithAudiencePolicy(ctx, token, nonce, SoleAudience)
}

// VerifyIDTokenWithAudiencePolicy verifies issuer signature, expiry, audience,
// nonce and token binding while applying the configured authorized-party rule.
func (c *DirectClient) VerifyIDTokenWithAudiencePolicy(ctx context.Context, token *ClientToken, nonce string, policy IDTokenAudiencePolicy) (result map[string]json.RawMessage, failure error) {
	return c.verifyIDToken(ctx, token, nonce, policy, nil)
}

// VerifyMicrosoftIDToken verifies a Microsoft v2 ID token against fixed keys
// from the connector's discovery document. The issuer must identify a tenant
// permitted by the configured Microsoft authority. The verifying key must be
// published for that issuer or the Microsoft tenant template.
func (c *DirectClient) VerifyMicrosoftIDToken(ctx context.Context, token *ClientToken, nonce string) (map[string]json.RawMessage, error) {
	audience := microsoft.Directory(c.options.Issuer)
	fixed := c.options.IDTokenKeys
	if !microsoft.ValidAudience(audience) || fixed == nil || !fixed.RequireKeyID || nonce == "" {
		return nil, ErrInvalidIDToken
	}
	return c.verifyIDToken(ctx, token, nonce, ConditionalAuthorizedParty, func(claims, key map[string]json.RawMessage) bool {
		tid := memberString(claims, "tid")
		issuer := microsoft.Issuer(tid)
		published := memberString(key, "issuer")
		return microsoft.Allows(audience, tid) && memberString(claims, "iss") == issuer && (published == microsoft.Template || published == issuer)
	})
}

func (c *DirectClient) verifyIDToken(ctx context.Context, token *ClientToken, nonce string, policy IDTokenAudiencePolicy, tenantIssuer func(claims, key map[string]json.RawMessage) bool) (result map[string]json.RawMessage, failure error) {
	defer finishClientExchange(ctx, &failure)
	if token == nil || token.IDToken.IsEmpty() || c.options.Issuer == "" {
		return nil, ErrInvalidIDToken
	}
	payload, key, err := c.verifyIssuerJWTWithKey(ctx, token.IDToken.Expose(), "", "jwt", "application/jwt")
	if err != nil {
		return nil, err
	}
	claims, err := readMembers(payload)
	if err != nil {
		return nil, ErrInvalidIDToken
	}
	issuerOK := memberString(claims, "iss") == c.options.Issuer
	if tenantIssuer != nil {
		issuerOK = tenantIssuer(claims, key)
	}
	if !issuerOK && tenantIssuer == nil {
		return nil, upstreamError("server_error", "ID token issuer does not match the configured issuer", ErrInvalidIDToken)
	}
	if !issuerOK || memberString(claims, "sub") == "" || !hasAudience(claims["aud"], c.options.ClientID) {
		return nil, ErrInvalidIDToken
	}
	if events, _ := readMembers(claims["events"]); events[logoutEvent] != nil {
		return nil, ErrInvalidIDToken
	}
	single := singleAudience(claims["aud"], c.options.ClientID)
	switch policy {
	case SoleAudience:
		if !single {
			return nil, ErrInvalidIDToken
		}
	case ConditionalAuthorizedParty, AudienceOnly:
	default:
		return nil, ErrInvalidIDToken
	}
	if policy != AudienceOnly && (!single || claims["azp"] != nil) && memberString(claims, "azp") != c.options.ClientID {
		return nil, ErrInvalidIDToken
	}
	if nonce != "" || claims["nonce"] != nil {
		if nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(memberString(claims, "nonce"))) != 1 {
			return nil, ErrIDTokenNonce
		}
	}
	now := time.Unix(c.options.Clock().Unix(), 0)
	latest := now.Add(c.options.IDTokenClockTolerance)
	issued, ok := numericDate(claims["iat"])
	exp, okExp := numericDate(claims["exp"])
	if ok && issued.After(latest) {
		return nil, upstreamError("server_error", "ID token is not valid yet. Check the client and provider clocks.", ErrInvalidIDToken)
	}
	if !ok || !okExp || !exp.After(issued) || JWTExpired(now, claims["exp"], c.options.IDTokenClockTolerance, true) {
		return nil, ErrInvalidIDToken
	}
	if raw := claims["nbf"]; raw != nil {
		nbf, ok := numericDate(raw)
		if ok && nbf.After(latest) {
			return nil, upstreamError("server_error", "ID token is not valid yet. Check the client and provider clocks.", ErrInvalidIDToken)
		}
		if !ok {
			return nil, ErrInvalidIDToken
		}
	}
	if claims["at_hash"] != nil {
		header, _, _ := strings.Cut(token.IDToken.Expose(), ".")
		raw, err := base64.RawURLEncoding.Strict().DecodeString(header)
		fields, parseErr := readMembers(raw)
		alg := memberString(fields, "alg")
		if err != nil || parseErr != nil || (alg != "RS256" && alg != "ES256") {
			return nil, ErrInvalidIDToken
		}
		digest := sha256.Sum256([]byte(token.AccessToken.Expose()))
		expected := base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
		if token.AccessToken.IsEmpty() || subtle.ConstantTimeCompare([]byte(expected), []byte(memberString(claims, "at_hash"))) != 1 {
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

func (c *DirectClient) verifyIssuerJWT(ctx context.Context, compact string, types ...string) ([]byte, error) {
	payload, _, err := c.verifyIssuerJWTWithKey(ctx, compact, types...)
	return payload, err
}

func (c *DirectClient) verifyIssuerJWTWithKey(ctx context.Context, compact string, types ...string) ([]byte, map[string]json.RawMessage, error) {
	reader := JWKSTokenReader{options: JWKSOptions{Issuer: c.options.Issuer, Algorithms: c.options.IDTokenAlgorithms}, http: c, keys: c.idKeys, failedAt: c.idKeysFailed}
	if fixed := c.options.IDTokenKeys; fixed != nil {
		reader.options.JWKSURL = fixed.URL
		reader.requireKeyID, reader.refreshUnknownKey = fixed.RequireKeyID, fixed.RefreshUnknownKey
	} else {
		doc, err := c.Discover(ctx)
		if err != nil {
			return nil, nil, err
		}
		reader.options.JWKSURL = memberString(doc, "jwks_uri")
		reader.refreshUnknownKey = true
		if err := safeEndpoint(reader.options.JWKSURL, c.options.AllowLoopbackHTTP); err != nil {
			return nil, nil, err
		}
	}
	return reader.verifyJWTWithKey(ctx, compact, types...)
}

// unverifiedClaims reads the payload of an ID token this client verified when
// it was issued.
func unverifiedClaims(raw string) (map[string]json.RawMessage, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidIDToken
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidIDToken
	}
	return readMembers(payload)
}
