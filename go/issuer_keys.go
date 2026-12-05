package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// SigningKeys is an ordered set of private issuer keys. Only the public
// components are served at /jwks. The first key is the default.
type SigningKeys struct {
	keys       []jose.JSONWebKey
	public     json.RawMessage
	algorithms []string
}

func NewSigningKeys(keys ...jose.JSONWebKey) (*SigningKeys, error) {
	if len(keys) == 0 {
		return nil, errors.New("missing issuer signing keys")
	}
	set := &SigningKeys{}
	pub := jose.JSONWebKeySet{}
	seen := map[string]bool{}
	for _, k := range keys {
		if k.KeyID == "" || seen[k.KeyID] || k.IsPublic() || !k.Valid() || k.Algorithm != "ES256" && k.Algorithm != "RS256" {
			return nil, errors.New("invalid private signing key or duplicate key ID")
		}
		public := k.Public()
		if !matchesJWK(&public, k.Algorithm) {
			return nil, errors.New("invalid issuer signing key type or usage")
		}
		raw, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		var owned jose.JSONWebKey
		if err = json.Unmarshal(raw, &owned); err != nil {
			return nil, err
		}
		seen[k.KeyID] = true
		set.keys = append(set.keys, owned)
		pub.Keys = append(pub.Keys, owned.Public())
		if !slices.Contains(set.algorithms, k.Algorithm) {
			set.algorithms = append(set.algorithms, k.Algorithm)
		}
	}
	data, err := json.Marshal(pub)
	if err != nil {
		return nil, err
	}
	set.public = data
	return set, nil
}
func (k *SigningKeys) sign(alg, typ string, claims map[string]any) (string, error) {
	if k == nil || len(k.keys) == 0 {
		return "", errors.New("missing issuer signing keys")
	}
	key := k.keys[0]
	if alg != "" {
		idx := slices.IndexFunc(k.keys, func(k jose.JSONWebKey) bool { return k.Algorithm == alg })
		if idx < 0 {
			return "", errors.New("no configured key for registered signing algorithm")
		}
		key = k.keys[idx]
	}
	opts := new(jose.SignerOptions).WithType(jose.ContentType(typ)).WithHeader("kid", key.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key.Key}, opts)
	if err != nil {
		return "", err
	}
	doc, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(doc)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

type issuerTokenGenerator struct {
	OpaqueTokenGenerator
	keys    *SigningKeys
	issuer  string
	clock   Clock
	clients ServerClients
}

func (g issuerTokenGenerator) GenerateAccessToken(ctx context.Context, r AccessTokenRequest) (string, error) {
	sub, err := r.Subject()
	if err != nil {
		return "", err
	}
	reg, err := lookupRegistration(ctx, g.clients, r.Client.ClientID())
	if err != nil {
		return "", err
	}
	if reg == nil || reg.Client == nil || reg.Client.ClientID() != r.Client.ClientID() {
		return "", errors.New("unknown issuing client")
	}
	switch reg.AccessTokenFormat {
	case "", "opaque":
		return g.OpaqueTokenGenerator.GenerateAccessToken(ctx, r)
	case "jwt":
	default:
		return "", errors.New("unknown registered access token format")
	}
	if r.ExpiresAt == nil {
		return "", errors.New("signed access token requires an expiry")
	}
	aud := r.Resource
	if aud == "" {
		aud = r.Client.ClientID()
	}
	claims := map[string]any{"iss": g.issuer, "aud": aud, "client_id": r.Client.ClientID(), "sub": sub, "iat": g.clock().Unix(), "exp": r.ExpiresAt.Unix(), "jti": randomCredential()}
	if len(r.Scope) > 0 {
		claims["scope"] = strings.Join(r.Scope, " ")
	}
	if r.Actor != nil {
		claims["act"] = r.Actor
	}
	if r.Confirmation != nil {
		claims["cnf"] = r.Confirmation
	}
	return g.keys.sign(reg.AccessTokenAlgorithm, "at+jwt", claims)
}

func (s *AuthorizationServer) idToken(token *Token, client *RegisteredClient) (string, error) {
	sub, err := token.Subject()
	if err != nil {
		return "", err
	}
	now := s.options.Services.Clock()
	claims := map[string]any{"sub": sub, "iss": s.options.Issuer, "aud": client.Client.ClientID(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	if token.Nonce != "" {
		claims["nonce"] = token.Nonce
	}
	if a := token.Authentication; a != nil {
		if a.AuthTime != nil {
			claims["auth_time"] = a.AuthTime.Unix()
		}
		if a.ACR != "" {
			claims["acr"] = a.ACR
		}
		if len(a.AMR) > 0 {
			claims["amr"] = a.AMR
		}
	}
	return s.options.SigningKeys.sign(client.IDTokenAlgorithm, "JWT", claims)
}
