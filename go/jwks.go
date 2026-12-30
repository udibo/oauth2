package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// JWKSOptions configures a JWKSTokenReader. Clock, Audience and a client lookup
// are required.
type JWKSOptions struct {
	Issuer, Audience, JWKSURL string
	Lookup                    ModelLookup
	Project                   ClaimProjection
	Clock                     Clock
	// HTTPClient's Timeout bounds each fetch; a nil client or a zero
	// Timeout means five seconds.
	HTTPClient        *http.Client
	AllowLoopbackHTTP bool
	// Algorithms defaults to ES256 and RS256. Only asymmetric algorithms are supported.
	Algorithms []string
	// Types lists accepted access-token media types. A nil list selects at+jwt.
	Types []string
	// ClockSkew is the leeway applied to exp and nbf for drift between the
	// issuer and this server. Nil selects DefaultJWKSClockSkew; it must not be
	// negative. A resource server re-checks the token's expiry with its own
	// ClockSkew, which defaults to none.
	ClockSkew *time.Duration
}

// DefaultJWKSClockSkew is the JWKS token reader's leeway on exp and nbf.
const DefaultJWKSClockSkew = 30 * time.Second

// JWKSTokenReader verifies JWT access tokens with keys fetched from the
// issuer's JWKS endpoint. Construct one and reuse it: it holds the key set for
// 10 minutes, then one request waits for the refresh while the others keep
// using the keys held. A token no held key matches refetches the set at once,
// at most every 30 seconds. While refreshes fail, the keys held keep verifying
// for up to 24 hours after they were last fetched. With no keys held, a failed
// fetch is tried again after about 1 second, then 2, 4, 8 and 16 seconds, then
// every 30.
type JWKSTokenReader struct {
	options                         JWKSOptions
	skew                            time.Duration
	http                            *DirectClient
	keys                            *MemoryDiscoveryCache
	requireKeyID, refreshUnknownKey bool
	// failedAt, when set, records a failed key set fetch (Unix nanoseconds);
	// no fetch is tried again until unknownKeyRefetchInterval has passed.
	failedAt *atomic.Int64
	// remote, when set, holds the keys instead of the keys field.
	remote *verificationKeyCache
}

// unknownKeyRefetchInterval is the shortest gap between key set fetches that
// an unknown kid can force, so a flood of forged kids cannot turn the reader
// into an amplifier against the key endpoint.
const unknownKeyRefetchInterval = 30 * time.Second

// jwksMaxStale bounds how long after their fetch a key set kept by a failed
// refetch may keep verifying, so a key the issuer has withdrawn stops being
// trusted even while its key endpoint is unreachable.
const jwksMaxStale = 24 * time.Hour

const defaultJWKSFetchTimeout = 5 * time.Second

// NewJWKSTokenReader checks o and returns a reader.
func NewJWKSTokenReader(o JWKSOptions) (*JWKSTokenReader, error) {
	if o.Clock == nil || (o.Lookup.Client == nil && o.Project.Client == nil) || o.Audience == "" {
		return nil, errors.New("JWKS reader requires clock, client lookup and audience")
	}
	if err := safeEndpoint(o.Issuer, o.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	u, _ := url.Parse(o.Issuer)
	if u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("issuer cannot contain a query")
	}
	if o.JWKSURL != "" {
		if err := safeEndpoint(o.JWKSURL, o.AllowLoopbackHTTP); err != nil {
			return nil, err
		}
	}
	skew := DefaultJWKSClockSkew
	if o.ClockSkew != nil {
		skew = *o.ClockSkew
	}
	if skew < 0 {
		return nil, errors.New("negative JWKS clock skew")
	}
	o.ClockSkew = nil
	o.Algorithms = slices.Clone(o.Algorithms)
	if o.Algorithms == nil {
		o.Algorithms = []string{"ES256", "RS256"}
	}
	if len(o.Algorithms) == 0 {
		return nil, errors.New("at least one signing algorithm required")
	}
	for _, alg := range o.Algorithms {
		switch alg {
		case "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA":
		default:
			if !slices.Contains(mlDSAAlgorithms(), alg) {
				return nil, errors.New("unsupported JWKS signing algorithm")
			}
		}
	}
	accepted := o.Types
	if accepted == nil {
		accepted = []string{"at+jwt"}
	}
	o.Types = nil
	for _, typ := range accepted {
		name := normalizeJWTType(typ)
		if name == "" {
			return nil, errors.New("empty access token type")
		}
		o.Types = append(o.Types, name, "application/"+name)
	}
	client := protocolHTTPClient(o.HTTPClient)
	if o.HTTPClient == nil || o.HTTPClient.Timeout <= 0 {
		client.Timeout = defaultJWKSFetchTimeout
	}
	r := &JWKSTokenReader{options: o, skew: skew, http: &DirectClient{http: client}}
	r.remote = &verificationKeyCache{clock: o.Clock, fetch: r.issuerKeyFetcher()}
	return r, nil
}

// Every fetch tries the known endpoint first, so a failing discovery never hides
// keys it serves. Discovery runs again only when that endpoint answers without a
// key set, since it would time out too while the issuer is unreachable.
func (r *JWKSTokenReader) issuerKeyFetcher() func(context.Context) ([]verificationKey, error) {
	known := r.options.JWKSURL
	return func(ctx context.Context) ([]verificationKey, error) {
		var knownErr error
		if known != "" {
			_, keys, err := r.fetchKeys(ctx, known)
			var unreachable *url.Error
			if err == nil || r.options.JWKSURL != "" || errors.Is(err, errNoIssuerKeys) || errors.As(err, &unreachable) {
				return keys, err
			}
			knownErr = err
		}
		discovered, err := r.discoverKeyEndpoint(ctx)
		if err != nil || discovered == known {
			return nil, errors.Join(knownErr, err)
		}
		_, keys, err := r.fetchKeys(ctx, discovered)
		if err == nil || known == "" {
			known = discovered
		}
		return keys, err
	}
}

func (r *JWKSTokenReader) discoverKeyEndpoint(ctx context.Context) (string, error) {
	u, _ := url.Parse(r.options.Issuer)
	origin := u.Scheme + "://" + u.Host
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	candidates := []string{origin + "/.well-known/oauth-authorization-server" + path, origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration"}
	for _, candidate := range slices.Compact(candidates) {
		doc, err := r.http.request(ctx, candidate, nil, 262144)
		if err != nil || memberString(doc, "issuer") != r.options.Issuer {
			continue
		}
		target := memberString(doc, "jwks_uri")
		if safeEndpoint(target, r.options.AllowLoopbackHTTP) == nil {
			return target, nil
		}
	}
	return "", errors.New("no usable issuer JWKS endpoint")
}

func (r *JWKSTokenReader) load(ctx context.Context) (cacheEntry, error) {
	raw, keys, err := r.fetchKeys(ctx, r.options.JWKSURL)
	if err != nil {
		return cacheEntry{}, err
	}
	entry := r.keys.fetchedEntry(raw)
	entry.verificationKeys = keys
	return entry, nil
}

func (r *JWKSTokenReader) fetchKeys(ctx context.Context, endpoint string) (json.RawMessage, []verificationKey, error) {
	fields, err := r.http.request(ctx, endpoint, nil, 262144)
	if err != nil {
		return nil, nil, err
	}
	raw := fields["keys"]
	var keys []json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || keys == nil || len(keys) > 128 {
		return nil, nil, errors.New("invalid issuer JWKS")
	}
	if len(keys) == 0 {
		return nil, nil, errNoIssuerKeys
	}
	var parsed []verificationKey
	for _, rawKey := range keys {
		fields, err := readMembers(rawKey)
		if err != nil {
			continue
		}
		// Keep even an unusable kid: only an unknown kid triggers a refetch.
		parsed = append(parsed, verificationKey{
			kid: memberString(fields, "kid"), members: fields,
			public: sync.OnceValue(func() *jose.JSONWebKey {
				if ops := fields["key_ops"]; ops != nil {
					var values []string
					if json.Unmarshal(ops, &values) != nil || !slices.Contains(values, "verify") {
						return nil
					}
				}
				var key jose.JSONWebKey
				if json.Unmarshal(rawKey, &key) != nil || !key.IsPublic() {
					return nil
				}
				return &key
			}),
		})
	}
	return raw, parsed, nil
}

func matchesJWK(key *jose.JSONWebKey, alg string) bool {
	if !key.IsPublic() || !key.Valid() || (key.Algorithm != "" && key.Algorithm != alg) || (key.Use != "" && key.Use != "sig") {
		return false
	}
	switch k := key.Key.(type) {
	case *ecdsa.PublicKey:
		return alg == "ES256" && k.Curve.Params().BitSize == 256 || alg == "ES384" && k.Curve.Params().BitSize == 384 || alg == "ES512" && k.Curve.Params().BitSize == 521
	case *rsa.PublicKey:
		return (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")) && k.N.BitLen() >= 2048
	case ed25519.PublicKey:
		return alg == "EdDSA"
	}
	return key.Algorithm == alg && matchesMLDSAKey(key.Key, alg)
}

// GetToken verifies an RFC 9068 access token before resolving its application models.
func (r *JWKSTokenReader) GetToken(ctx context.Context, compact string) (*Token, error) {
	if IsSecretPlaceholder(compact) {
		return nil, nil
	}
	payload, err := r.verifyJWT(ctx, compact, r.options.Types...)
	if err != nil || payload == nil {
		return nil, err
	}
	return r.token(ctx, compact, payload)
}

func (r *JWKSTokenReader) verifyJWT(ctx context.Context, compact string, types ...string) ([]byte, error) {
	payload, _, err := r.verifyJWTWithKey(ctx, compact, types...)
	return payload, err
}

// Return metadata only from the key that actually verified the signature.
// A key ID need not be unique within the set.
func (r *JWKSTokenReader) verifyJWTWithKey(ctx context.Context, compact string, types ...string) ([]byte, map[string]json.RawMessage, error) {
	fields := compactHeader(compact)
	if fields == nil {
		return nil, nil, nil
	}
	typ := strings.ToLower(memberString(fields, "typ"))
	if fields["typ"] != nil && typ == "" || !slices.Contains(types, typ) {
		return nil, nil, nil
	}
	alg := memberString(fields, "alg")
	if !slices.Contains(r.options.Algorithms, alg) {
		return nil, nil, nil
	}
	kid := memberString(fields, "kid")
	if (r.requireKeyID || fields["kid"] != nil) && kid == "" {
		return nil, nil, nil
	}
	jws, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	if err != nil || !canonicalCompactJWS(compact) {
		return nil, nil, nil
	}
	if r.remote != nil {
		return r.verifyWithRemoteKeys(ctx, jws, kid, alg)
	}
	load := r.load
	for attempt := 0; attempt < 2; attempt++ {
		if r.failedAt != nil {
			if at := r.failedAt.Load(); at != 0 && r.keys.now().Sub(time.Unix(0, at)) < unknownKeyRefetchInterval {
				e, _ := NewError(ErrorOptions{Code: "temporarily_unavailable", Cause: errors.New("the key set fetch failed moments ago")})
				return nil, nil, e
			}
		}
		entry, err := r.keys.resolveEntry(ctx, r.options.Issuer, load)
		if err != nil {
			if r.failedAt != nil && ctx.Err() == nil {
				r.failedAt.Store(r.keys.now().UnixNano())
			}
			e, _ := NewError(ErrorOptions{Code: "temporarily_unavailable", Cause: err})
			return nil, nil, e
		}
		payload, key, found := verifyWithKeys(entry.verificationKeys, jws, kid, alg)
		if found || !r.refreshUnknownKey || kid == "" || attempt == 1 {
			return payload, key, nil
		}
		if r.keys.loadedWithin(r.options.Issuer, entry, unknownKeyRefetchInterval) {
			return nil, nil, nil
		}
		r.keys.forget(r.options.Issuer, entry)
		// A failed refetch keeps the known keys cached for another TTL, so
		// tokens with unknown kids do not each start a fetch while the key
		// endpoint is down, but never past jwksMaxStale after their fetch.
		load = func(ctx context.Context) (cacheEntry, error) {
			doc, err := r.load(ctx)
			if err == nil {
				return doc, nil
			}
			if ctx.Err() != nil {
				return cacheEntry{}, err
			}
			if entry.NeverExpires {
				return entry, nil
			}
			if r.keys.now().Sub(entry.fetchedAt) > jwksMaxStale {
				return cacheEntry{}, err
			}
			kept := r.keys.fetchedEntry(entry.Metadata)
			kept.fetchedAt = entry.fetchedAt
			kept.verificationKeys = entry.verificationKeys
			if bound := entry.fetchedAt.Add(jwksMaxStale); kept.ExpiresAt.After(bound) {
				kept.ExpiresAt = bound
			}
			return kept, nil
		}
	}
	return nil, nil, nil
}

func (r *JWKSTokenReader) verifyWithRemoteKeys(ctx context.Context, jws *jose.JSONWebSignature, kid, alg string) ([]byte, map[string]json.RawMessage, error) {
	var tried *verificationKeySet
	for _, refetch := range []bool{false, true} {
		set, err := r.remote.resolve(ctx, refetch)
		if err != nil {
			e, _ := NewError(ErrorOptions{Code: "temporarily_unavailable", Cause: err})
			return nil, nil, e
		}
		if set == tried {
			break
		}
		tried = set
		payload, key, _ := verifyWithKeys(set.keys, jws, kid, alg)
		if payload != nil {
			return payload, key, nil
		}
		if kid != "" && slices.ContainsFunc(set.keys, func(k verificationKey) bool { return k.kid == kid && k.usableFor(alg) }) {
			break
		}
	}
	return nil, nil, nil
}

// Parse a matching key once, without holding the discovery cache lock.
// Preserve document order for duplicate kid values and tokens without kid.
type verificationKey struct {
	kid     string
	members map[string]json.RawMessage
	public  func() *jose.JSONWebKey
}

func (k verificationKey) usableFor(alg string) bool {
	key := k.public()
	return key != nil && matchesJWK(key, alg)
}

func verifyWithKeys(keys []verificationKey, jws *jose.JSONWebSignature, kid, alg string) ([]byte, map[string]json.RawMessage, bool) {
	found := false
	for _, candidate := range keys {
		if kid != "" && candidate.kid != kid {
			continue
		}
		found = true
		if !candidate.usableFor(alg) {
			continue
		}
		payload, err := jws.Verify(candidate.public().Key)
		if err != nil {
			continue
		}
		// An issuer callback may mutate its input. Give it request-local members.
		members := cloneClaims(candidate.members)
		return payload, members, true
	}
	return nil, nil, found
}

func (r *JWKSTokenReader) token(ctx context.Context, compact string, payload []byte) (*Token, error) {
	data, err := readMembers(payload)
	if err != nil || memberString(data, "iss") != r.options.Issuer || !hasAudience(data["aud"], r.options.Audience) {
		return nil, nil
	}
	for _, key := range []string{"client_id", "jti", "sub"} {
		if memberString(data, key) == "" {
			return nil, nil
		}
	}
	for _, key := range []string{"nonce", "at_hash", "c_hash", "s_hash"} {
		if data[key] != nil {
			return nil, nil
		}
	}
	now := r.options.Clock()
	if _, ok := numericDate(data["iat"]); !ok || JWTExpired(now, data["exp"], r.skew, true) {
		return nil, nil
	}
	exp, ok := numericDate(data["exp"])
	if !ok {
		return nil, nil
	}
	if raw := data["nbf"]; raw != nil {
		nbf, ok := numericDate(raw)
		if !ok || time.Unix(now.Unix(), 0).Before(nbf.Add(-r.skew)) {
			return nil, nil
		}
	}
	// A fractional exp remains valid throughout its containing whole second.
	if exp.Nanosecond() != 0 {
		exp = time.Unix(exp.Unix()+1, 0)
	}
	token := &Token{AccessToken: secret(compact), Claims: data}
	token.ExpiresAt = &exp
	return tokenFromClaims(ctx, token, r.options.Project.lookup(r.options.Lookup, token.Claims), "")
}
