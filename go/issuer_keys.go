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

// SigningKeys holds an immutable snapshot of current signing keys and public
// verification keys. The first current key is the default for signing.
type SigningKeys struct {
	keys         []jose.JSONWebKey
	verification jose.JSONWebKeySet
	public       json.RawMessage
	algorithms   []string
}

// NewSigningKeys configures one current private key per signing algorithm.
func NewSigningKeys(keys ...jose.JSONWebKey) (*SigningKeys, error) {
	return NewRotatingSigningKeys(keys, nil)
}

// NewRotatingSigningKeys also publishes previous keys for verification during
// rotation. Previous keys may be public. Keep them for the lifetime of tokens
// already issued and the verifier's JWKS cache interval.
func NewRotatingSigningKeys(current, previous []jose.JSONWebKey) (*SigningKeys, error) {
	if len(current) == 0 {
		return nil, errors.New("missing issuer signing keys")
	}
	set := &SigningKeys{}
	seen := make(map[string]bool)
	for _, key := range current {
		if key.IsPublic() || seen[key.KeyID] || slices.Contains(set.algorithms, key.Algorithm) {
			return nil, errors.New("current signing keys must be private and have unique key IDs and algorithms")
		}
		owned, err := snapshotIssuerKey(key, false)
		if err != nil {
			return nil, err
		}
		set.keys = append(set.keys, owned)
		set.algorithms = append(set.algorithms, owned.Algorithm)
		set.verification.Keys = append(set.verification.Keys, owned.Public())
		seen[key.KeyID] = true
	}
	for _, key := range previous {
		if seen[key.KeyID] {
			continue
		}
		public, err := snapshotIssuerKey(key, true)
		if err != nil {
			return nil, err
		}
		set.verification.Keys = append(set.verification.Keys, public)
		seen[key.KeyID] = true
	}
	data, err := json.Marshal(set.verification)
	if err != nil {
		return nil, err
	}
	set.public = data
	return set, nil
}

func snapshotIssuerKey(key jose.JSONWebKey, publicOnly bool) (jose.JSONWebKey, error) {
	if key.KeyID == "" || !key.Valid() || !slices.Contains(SigningAlgorithms(), key.Algorithm) {
		return jose.JSONWebKey{}, errors.New("invalid issuer signing key")
	}
	public := key.Public()
	if !matchesJWK(&public, key.Algorithm) {
		return jose.JSONWebKey{}, errors.New("invalid issuer signing key type or usage")
	}
	if publicOnly {
		key = public
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	if !publicOnly {
		return ImportSigningKey(raw)
	}
	var owned jose.JSONWebKey
	err = json.Unmarshal(raw, &owned)
	return owned, err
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

// JWTTokenGeneratorOptions configures RFC 9068 access tokens and opaque refresh
// tokens. An optional registry selects the registered signing algorithm and
// honors clients that explicitly request opaque credentials.
type JWTTokenGeneratorOptions struct {
	// KeyProvider resolves the snapshot for each signed access token. Supply either KeyProvider or SigningKeys.
	KeyProvider       SigningKeyProvider
	SigningKeys       *SigningKeys
	Issuer, Audience  string
	Clock             Clock
	Clients           ServerClients
	Lifetime          time.Duration
	MaxTokenBytes     int
	AllowLoopbackHTTP bool
	UserClaims        UserClaims
}

// NewJWTTokenGenerator creates a standalone generator. The default JWT lifetime
// is one hour. A shorter expiry supplied by the grant always takes precedence.
func NewJWTTokenGenerator(o JWTTokenGeneratorOptions) (TokenGenerator, error) {
	if o.Clock == nil || (o.SigningKeys == nil) == (o.KeyProvider == nil) || o.SigningKeys != nil && len(o.SigningKeys.keys) == 0 {
		return nil, errors.New("JWT generation requires keys and a clock")
	}
	if err := safeEndpoint(o.Issuer, o.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	if strings.Contains(o.Issuer, "?") {
		return nil, errors.New("issuer must not contain a query")
	}
	if o.Lifetime == 0 {
		o.Lifetime = time.Hour
	}
	if o.Lifetime < time.Second || o.Lifetime%time.Second != 0 {
		return nil, errors.New("JWT lifetime requires positive whole seconds")
	}
	budget, err := (TokenBudgets{AccessTokenBytes: o.MaxTokenBytes}).resolve()
	if err != nil {
		return nil, err
	}
	return issuerTokenGenerator{keys: o.SigningKeys, provider: o.KeyProvider, issuer: o.Issuer, clock: o.Clock, clients: o.Clients, maxBytes: budget.AccessTokenBytes, audience: o.Audience, lifetime: o.Lifetime, userClaims: o.UserClaims, defaultJWT: true}, nil
}

type issuerTokenGenerator struct {
	provider   SigningKeyProvider
	audience   string
	lifetime   time.Duration
	defaultJWT bool
	userClaims UserClaims
	OpaqueTokenGenerator
	keys     *SigningKeys
	issuer   string
	clock    Clock
	clients  ServerClients
	maxBytes int
}

func (g issuerTokenGenerator) GenerateAccessToken(ctx context.Context, r AccessTokenRequest) (string, error) {
	sub, err := r.Subject()
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	reg := &RegisteredClient{Client: r.Client}
	if g.clients != nil {
		reg, err = lookupRegistration(ctx, g.clients, r.Client.ClientID())
		if err != nil {
			return "", err
		}
		if reg == nil || reg.Client == nil || reg.Client.ClientID() != r.Client.ClientID() {
			return "", errors.New("unknown issuing client")
		}
	}
	switch reg.AccessTokenFormat {
	case "":
		if !g.defaultJWT {
			return g.OpaqueTokenGenerator.GenerateAccessToken(ctx, r)
		}
	case "opaque":
		return g.OpaqueTokenGenerator.GenerateAccessToken(ctx, r)
	case "jwt":
	default:
		return "", errors.New("unknown registered access token format")
	}
	now := g.clock()
	expires := r.ExpiresAt
	if g.lifetime != 0 {
		limit := now.Add(g.lifetime)
		expires = earlier(expires, &limit)
	}
	if expires == nil {
		return "", errors.New("signed access token requires an expiry")
	}
	aud := r.Resource
	if aud == "" {
		aud = g.audience
	}
	if aud == "" {
		aud = r.Client.ClientID()
	}
	claims := map[string]any{"iss": g.issuer, "aud": aud, "client_id": r.Client.ClientID(), "sub": sub, "iat": now.Unix(), "exp": expires.Unix(), "jti": randomCredential()}
	if g.userClaims != nil && r.User != nil {
		extra, err := g.userClaims(ctx, r.GrantSubject, copyAuth(r.Authentication))
		if err != nil {
			return "", err
		}
		for name, value := range extra {
			switch name {
			case "iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope", "scp", "act", "cnf":
				continue
			}
			claims[name] = value
		}
	}
	if r.Scope.Present() {
		claims["scope"] = r.Scope.String()
	}
	if r.Actor != nil {
		claims["act"] = r.Actor
	}
	if r.Confirmation != nil {
		claims["cnf"] = r.Confirmation
	}
	keys := g.keys
	if g.provider != nil {
		keys, err = g.provider.snapshot(ctx)
		if err != nil {
			return "", err
		}
	}
	value, _, err := keys.signWithBudget(reg.AccessTokenAlgorithm, "at+jwt", claims, g.maxBytes)
	return value, err
}

func (s *AuthorizationServer) idToken(ctx context.Context, token *Token, client *RegisteredClient) (string, error) {
	sub, err := token.Subject()
	if err != nil {
		return "", err
	}
	now := s.options.Services.Clock()
	claims := map[string]any{"sub": sub, "iss": s.options.Issuer, "aud": client.Client.ClientID(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	if hook := s.options.UserClaims; hook != nil {
		extra, err := hook(ctx, token.GrantSubject, copyAuth(token.Authentication))
		if err != nil {
			return "", err
		}
		for name, value := range extra {
			switch name {
			case "sub", "iss", "aud", "iat", "exp", "nonce", "auth_time", "acr", "amr", "at_hash", "events", "act":
				continue
			}
			claims[name] = value
		}
	}
	if token.Actor != nil {
		claims["act"] = token.Actor
	}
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
	value, _, err := s.options.SigningKeys.signWithBudget(client.IDTokenAlgorithm, "JWT", claims, s.options.TokenBudgets.IDTokenBytes)
	return value, err
}
