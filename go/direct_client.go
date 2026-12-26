package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// IDTokenKeySet configures a trusted issuer's fixed verification endpoint.
type IDTokenKeySet struct {
	URL string
	// TTL defaults to DefaultIDTokenKeyTTL and is capped at 24 hours.
	TTL time.Duration
	// RequireKeyID refuses tokens without a protected kid.
	RequireKeyID bool
	// RefreshUnknownKey reloads the set once when a named key is absent. When
	// that reload fails the set already held keeps verifying for another TTL,
	// but never past 24 hours after it was last fetched.
	RefreshUnknownKey bool
}

// DefaultIDTokenKeyTTL is how long a fetched ID token key set is reused. A
// token naming a key the set lacks refetches it sooner, at most every 30
// seconds, so a rotation is picked up without waiting for the TTL.
const DefaultIDTokenKeyTTL = time.Hour

// DefaultIDTokenClockTolerance is the leeway on an ID token's times
// (id_token_clock_tolerance in spec/defaults.yaml).
const DefaultIDTokenClockTolerance = 120 * time.Second

// DirectClientOptions configures a confidential or public client for a trusted
// issuer. Explicit endpoints are useful when discovery is unavailable.
type DirectClientOptions struct {
	// AuthRequestTTL bounds a pending authorization and defaults to ten minutes.
	AuthRequestTTL time.Duration
	// AuthorizationParams supplies provider parameters shared by sign-ins.
	AuthorizationParams                                                             map[string]string
	AuthorizationEndpoint, RevocationEndpoint, UserInfoEndpoint, EndSessionEndpoint string
	// RequireAuthorizationResponseIssuer sets the RFC 9207 requirement for a
	// fixed authorization endpoint. The default requires the configured issuer.
	// Discovery uses the issuer's advertised policy.
	RequireAuthorizationResponseIssuer *bool
	// IDTokenAlgorithms limits signature algorithms for ID and logout tokens.
	// Nil selects ES256 and RS256. ML-DSA is opt-in on Go 1.27 and later.
	IDTokenAlgorithms []string
	// IDTokenKeys bypasses discovery for ID and logout token verification. A
	// client with a fixed AuthorizationEndpoint or DeviceAuthorizationEndpoint
	// must set it, since those flows return ID tokens.
	IDTokenKeys *IDTokenKeySet
	// IDTokenClockTolerance is the leeway on an ID token's exp, and on how far
	// ahead its iat and nbf may be. Zero selects DefaultIDTokenClockTolerance.
	IDTokenClockTolerance time.Duration
	// DPoPKey binds token and resource requests to an ES256 key.
	DPoPKey                                                           *DPoPKey
	Issuer, ClientID                                                  string
	ClientSecret                                                      Secret
	TokenEndpoint, IntrospectionEndpoint, DeviceAuthorizationEndpoint string
	TokenEndpointAuthMethod                                           ClientAuthMethod
	Clock                                                             Clock
	DiscoveryCache                                                    DiscoveryCache
	HTTPClient                                                        *http.Client
	// AllowLoopbackHTTP permits HTTP for literal loopback destinations.
	// Browser-facing redirect URIs may also use the exact localhost name.
	AllowLoopbackHTTP bool
	// DisallowPrivateNetwork restricts every connection to public Internet peers.
	DisallowPrivateNetwork bool
}

// DirectClient talks to an authorization server for an application that holds
// its own tokens: authorization code, device, refresh, revocation,
// introspection and resource requests. Create one with NewDirectClient.
type DirectClient struct {
	options       DirectClientOptions
	http          *http.Client
	cache         DiscoveryCache
	discoveryMemo *MemoryDiscoveryCache
	idKeys        *MemoryDiscoveryCache
	// idKeysFailed holds when the last ID token key fetch failed, in Unix
	// nanoseconds, so a failing endpoint is asked at most every 30 seconds.
	idKeysFailed *atomic.Int64
	tokenNonce   *atomic.Pointer[tokenEndpointNonce]
}

type tokenEndpointNonce struct {
	endpoint string
	value    string
}

// Issuer returns the configured issuer identifier.
func (c *DirectClient) Issuer() string { return c.options.Issuer }

// ClientID returns the registered OAuth client identifier.
func (c *DirectClient) ClientID() string { return c.options.ClientID }

// AuthRequestLifetime returns the configured lifetime of a pending sign-in.
func (c *DirectClient) AuthRequestLifetime() time.Duration {
	if c.options.AuthRequestTTL == 0 {
		return authRequestLifetime
	}
	return c.options.AuthRequestTTL
}

// NewDirectClient validates the configured destinations before credentials
// can reach the network. Protocol requests do not follow redirects.
func NewDirectClient(o DirectClientOptions) (*DirectClient, error) {
	if o.IDTokenClockTolerance < 0 {
		return nil, errors.New("negative ID token clock tolerance")
	}
	if o.IDTokenClockTolerance == 0 {
		o.IDTokenClockTolerance = DefaultIDTokenClockTolerance
	}
	if o.AuthRequestTTL < 0 {
		return nil, errors.New("negative pending authorization lifetime")
	}
	if o.AuthRequestTTL == 0 {
		o.AuthRequestTTL = authRequestLifetime
	}
	if o.ClientID == "" || o.Clock == nil {
		return nil, errors.New("client ID and clock required")
	}
	if o.AuthorizationEndpoint != "" && o.Issuer == "" {
		return nil, errors.New("a fixed authorization endpoint requires its issuer")
	}
	if (o.AuthorizationEndpoint != "" || o.DeviceAuthorizationEndpoint != "") && o.IDTokenKeys == nil {
		return nil, errors.New("a fixed authorization or device authorization endpoint returns ID tokens, which must be verified: set IDTokenKeys to the issuer's JWKS")
	}
	if o.RequireAuthorizationResponseIssuer != nil && o.AuthorizationEndpoint == "" {
		return nil, errors.New("issuer response override requires a fixed authorization endpoint")
	}
	if err := checkAuthorizationParams(o.AuthorizationParams); err != nil {
		return nil, err
	}
	o.AuthorizationParams = maps.Clone(o.AuthorizationParams)
	o.RequireAuthorizationResponseIssuer = copyPtr(o.RequireAuthorizationResponseIssuer)
	if o.Issuer == "" && o.TokenEndpoint == "" && o.IntrospectionEndpoint == "" && o.DeviceAuthorizationEndpoint == "" && o.RevocationEndpoint == "" && o.UserInfoEndpoint == "" && o.EndSessionEndpoint == "" {
		return nil, errors.New("issuer or explicit endpoint required")
	}
	if o.IDTokenAlgorithms == nil {
		o.IDTokenAlgorithms = []string{"ES256", "RS256"}
	} else {
		o.IDTokenAlgorithms = slices.Clone(o.IDTokenAlgorithms)
	}
	if len(o.IDTokenAlgorithms) == 0 {
		return nil, errors.New("empty ID token algorithm allowlist")
	}
	supported := SigningAlgorithms()
	for _, alg := range o.IDTokenAlgorithms {
		if !slices.Contains(supported, alg) {
			return nil, errors.New("unsupported ID token signing algorithm")
		}
	}
	keyTTL := DefaultIDTokenKeyTTL
	if o.IDTokenKeys != nil {
		fixed := *o.IDTokenKeys
		if o.Issuer == "" || fixed.TTL < 0 || safeEndpoint(fixed.URL, o.AllowLoopbackHTTP) != nil {
			return nil, errors.New("fixed ID token keys require an issuer, a safe JWKS URL and a nonnegative cache lifetime")
		}
		if fixed.TTL != 0 {
			keyTTL = min(fixed.TTL, jwksMaxStale)
		}
		o.IDTokenKeys = &fixed
	}
	if o.TokenEndpointAuthMethod == "" {
		if o.ClientSecret.IsEmpty() {
			o.TokenEndpointAuthMethod = AuthNone
		} else {
			o.TokenEndpointAuthMethod = AuthClientSecretBasic
		}
	}
	switch o.TokenEndpointAuthMethod {
	case AuthNone:
		if !o.ClientSecret.IsEmpty() {
			return nil, errors.New("public client must omit the secret")
		}
	case AuthClientSecretBasic, AuthClientSecretPost:
		if o.ClientSecret.IsEmpty() {
			return nil, errors.New("client authentication requires a secret")
		}
	default:
		return nil, errors.New("unknown client authentication method")
	}
	for _, value := range []string{o.Issuer, o.AuthorizationEndpoint, o.TokenEndpoint, o.IntrospectionEndpoint, o.DeviceAuthorizationEndpoint, o.RevocationEndpoint, o.UserInfoEndpoint, o.EndSessionEndpoint} {
		if value != "" {
			if err := safeEndpoint(value, o.AllowLoopbackHTTP); err != nil {
				return nil, err
			}
		}
	}
	if o.Issuer != "" {
		u, _ := url.Parse(o.Issuer)
		if u.RawQuery != "" || u.ForceQuery {
			return nil, errors.New("issuer must not contain a query")
		}
	}
	cache := o.DiscoveryCache
	if cache == nil {
		cache = NewMemoryDiscoveryCache(o.Clock, DefaultDiscoveryTTL, DefaultDiscoveryCacheMaxEntries)
	}
	client := protocolHTTPClient(o.HTTPClient)
	if o.DisallowPrivateNetwork {
		if client.Transport != nil {
			return nil, errors.New("private network restrictions require the built-in transport")
		}
		client.Transport = publicTransport()
	}
	var memo *MemoryDiscoveryCache
	if o.DiscoveryCache != nil {
		memo = NewMemoryDiscoveryCache(o.Clock, DefaultDiscoveryTTL, 1)
	}
	return &DirectClient{options: o, http: client, cache: cache, discoveryMemo: memo, idKeys: NewMemoryDiscoveryCache(o.Clock, keyTTL, 1), idKeysFailed: new(atomic.Int64), tokenNonce: new(atomic.Pointer[tokenEndpointNonce])}, nil
}

const defaultRequestTimeout = 10 * time.Second

func protocolHTTPClient(source *http.Client) *http.Client {
	client := &http.Client{Timeout: defaultRequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if source != nil {
		client.Transport = source.Transport
		if source.Timeout > 0 {
			client.Timeout = source.Timeout
		}
	}
	return client
}

func safeEndpoint(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "#\\") || u.Opaque != "" {
		return errors.New("invalid endpoint URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if allowLoopback && u.Scheme == "http" && err == nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("protocol endpoints require HTTPS")
}

// A redirect URI is passed to the browser. Server-side connections still use
// safeEndpoint and require a literal loopback address for development HTTP.
func safeRedirectURI(raw string, allowLoopback bool) error {
	if allowLoopback {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "http" && strings.EqualFold(u.Hostname(), "localhost") && u.User == nil && !strings.ContainsAny(raw, "#\\") {
			return nil
		}
	}
	return safeEndpoint(raw, allowLoopback)
}

func readMembers(body []byte) (map[string]json.RawMessage, error) {
	return jsonobject.Decode(body)
}

func memberString(fields map[string]json.RawMessage, name string) string {
	var value string
	_ = json.Unmarshal(fields[name], &value)
	return value
}

func (c *DirectClient) postOrGet(ctx context.Context, target string, form url.Values, limit int64) ([]byte, int, error) {
	method := http.MethodGet
	var input io.Reader
	if form != nil {
		method = http.MethodPost
		if o := c.options; o.TokenEndpointAuthMethod != AuthClientSecretBasic {
			form.Set("client_id", o.ClientID)
			if o.TokenEndpointAuthMethod == AuthClientSecretPost {
				form.Set("client_secret", o.ClientSecret.Expose())
			}
		}
		input = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, input)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c.options.TokenEndpointAuthMethod == AuthClientSecretBasic {
			req.Header.Set("Authorization", BasicAuth(c.options.ClientID, c.options.ClientSecret.Expose()))
		}
	}
	bind := form != nil && form.Has("grant_type") && c.options.DPoPKey != nil
	nonce := ""
	if bind {
		if saved := c.tokenNonce.Load(); saved != nil && saved.endpoint == target {
			nonce = saved.value
		}
	}
	for attempt := 0; ; attempt++ {
		if bind {
			proof, err := c.options.DPoPKey.Proof(c.options.Clock, method, target, "", nonce)
			if err != nil {
				return nil, 0, err
			}
			req.Header.Set("DPoP", proof)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, 0, err
		}
		body, err := readLimitedResponse(resp, limit)
		if err != nil {
			return nil, 0, err
		}
		nonces := resp.Header.Values("DPoP-Nonce")
		if bind && len(nonces) == 1 && nonces[0] != "" {
			nonce = nonces[0]
			c.tokenNonce.Store(&tokenEndpointNonce{endpoint: target, value: nonce})
			if attempt != 0 || (resp.StatusCode != 400 && resp.StatusCode != 401) {
				return body, resp.StatusCode, nil
			}
			fields, _ := readMembers(body)
			if memberString(fields, "error") == "use_dpop_nonce" {
				req.Body, err = req.GetBody()
				if err != nil {
					return nil, 0, err
				}
				continue
			}
		}
		return body, resp.StatusCode, nil
	}
}

func readLimitedResponse(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("protocol response exceeded size limit")
	}
	return body, nil
}

func (c *DirectClient) request(ctx context.Context, target string, form url.Values, limit int64) (map[string]json.RawMessage, error) {
	body, status, err := c.postOrGet(ctx, target, form, limit)
	if err != nil {
		return nil, err
	}

	fields, parseErr := readMembers(body)
	if status < 200 || status >= 300 {
		if status >= 400 && status < 500 && parseErr == nil {
			code := memberString(fields, "error")
			if _, ok := errorCodes[code]; ok {
				return nil, upstreamError(code, memberString(fields, "error_description"), nil)
			}
		}
		return nil, fmt.Errorf("protocol endpoint returned HTTP %d", status)
	}
	return fields, parseErr
}

func (c *DirectClient) endpoint(ctx context.Context, name, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	fields, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	target := memberString(fields, name)
	if err := safeEndpoint(target, c.options.AllowLoopbackHTTP); err != nil {
		return "", err
	}
	return target, nil
}

// Discover returns the validated metadata for this client's issuer.
func (c *DirectClient) Discover(ctx context.Context) (result map[string]json.RawMessage, failure error) {
	defer finishClientExchange(ctx, &failure)
	issuer := strings.TrimSuffix(c.options.Issuer, "/")
	if issuer == "" {
		return nil, errors.New("missing issuer for endpoint discovery")
	}
	load := func(ctx context.Context) (DiscoveryEntry, error) { return c.discoveryEntry(ctx, issuer) }
	var entry DiscoveryEntry
	var err error
	if c.discoveryMemo == nil {
		entry, err = load(ctx)
	} else {
		var memo cacheEntry
		memo, err = c.discoveryMemo.resolveEntry(ctx, issuer, func(ctx context.Context) (cacheEntry, error) {
			found, err := load(ctx)
			return cacheEntry{DiscoveryEntry: found}, err
		})
		entry = memo.DiscoveryEntry
	}
	if err != nil {
		return nil, err
	}
	return readMembers(entry.Metadata)
}

func (c *DirectClient) discoveryEntry(ctx context.Context, issuer string) (DiscoveryEntry, error) {
	entry, err := c.cache.Resolve(ctx, issuer, func(ctx context.Context) (json.RawMessage, error) {
		var last error
		for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
			fields, err := c.request(ctx, issuer+path, nil, 262144)
			if err != nil {
				last = err
				continue
			}
			if strings.TrimSuffix(memberString(fields, "issuer"), "/") != issuer {
				last = errors.New("discovery issuer mismatch")
				continue
			}
			if err := validateEndpoints(fields, c.options.AllowLoopbackHTTP); err != nil {
				return nil, err
			}
			return json.Marshal(fields)
		}
		return nil, last
	})
	if err != nil {
		return DiscoveryEntry{}, err
	}
	fields, err := readMembers(entry.Metadata)
	if err != nil {
		return DiscoveryEntry{}, err
	}
	if strings.TrimSuffix(memberString(fields, "issuer"), "/") != issuer {
		return DiscoveryEntry{}, errors.New("cached discovery issuer mismatch")
	}
	if err := validateEndpoints(fields, c.options.AllowLoopbackHTTP); err != nil {
		return DiscoveryEntry{}, err
	}
	return entry, nil
}

func validateEndpoints(fields map[string]json.RawMessage, allowLoopback bool) error {
	for _, key := range []string{"authorization_endpoint", "token_endpoint", "introspection_endpoint", "revocation_endpoint", "userinfo_endpoint", "end_session_endpoint", "device_authorization_endpoint", "jwks_uri"} {
		raw := fields[key]
		if raw == nil || bytes.Equal(raw, []byte("null")) {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return errors.New("invalid discovery endpoint")
		}
		if value != "" {
			if err := safeEndpoint(value, allowLoopback); err != nil {
				return err
			}
		}
	}
	return nil
}

// ClientToken is the credential and metadata returned by a machine grant.
type ClientToken struct {
	AccessToken, RefreshToken, IDToken Secret
	TokenType                          string
	Scope                              Scope
	ExpiresAt                          *time.Time
}

// StoredClientToken is the JSON form of a [ClientToken], with its secrets as
// plain text. Treat it as a credential.
type StoredClientToken struct {
	AccessToken, TokenType, RefreshToken, IDToken string
	Scope                                         Scope
	ExpiresAt                                     *time.Time
}

// Stored exposes the token's secrets for a store to write.
func (t ClientToken) Stored() StoredClientToken {
	return StoredClientToken{AccessToken: t.AccessToken.Expose(), TokenType: t.TokenType, RefreshToken: t.RefreshToken.Expose(), IDToken: t.IDToken.Expose(), Scope: t.Scope, ExpiresAt: t.ExpiresAt}
}

// Restore wraps the stored secrets again. It fails when a secret is
// [SecretPlaceholder], which means the token was written without Stored.
func (t StoredClientToken) Restore() (ClientToken, error) {
	var out ClientToken
	var err error
	for _, f := range []struct {
		dst *Secret
		src string
	}{{&out.AccessToken, t.AccessToken}, {&out.RefreshToken, t.RefreshToken}, {&out.IDToken, t.IDToken}} {
		if *f.dst, err = NewSecret(f.src); err != nil {
			return ClientToken{}, err
		}
	}
	out.TokenType, out.Scope, out.ExpiresAt = t.TokenType, t.Scope, t.ExpiresAt
	return out, nil
}

// ClientCredentialsToken exchanges confidential-client credentials. An
// endpoint returning a sender-constrained token is refused until the client
// can present the corresponding proof.
func (c *DirectClient) ClientCredentialsToken(ctx context.Context, scope Scope) (result *ClientToken, failure error) {
	defer finishClientExchange(ctx, &failure)
	if c.options.ClientSecret.IsEmpty() {
		return nil, upstreamError("invalid_client", "client credentials grant requires a confidential client", nil)
	}
	target, err := c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope.Present() {
		form.Set("scope", scope.String())
	}
	return c.exchange(ctx, target, form)
}

// ClientExchange carries validated tokens and the original response members.
// Raw contains credentials and should be treated as a secret.
type ClientExchange struct {
	Token           *ClientToken
	Raw             map[string]json.RawMessage
	ReturnTo        string
	ReplacesSession Secret
	MaxAge          RecordedMaxAge
	ScopeForwarded  *bool
}

func tokenOnly(result *ClientExchange, err error) (*ClientToken, error) {
	if err != nil {
		return nil, err
	}
	return result.Token, nil
}

func (c *DirectClient) exchange(ctx context.Context, target string, form url.Values) (*ClientToken, error) {
	return tokenOnly(c.exchangeResult(ctx, target, form))
}

func (c *DirectClient) exchangeResult(ctx context.Context, target string, form url.Values) (*ClientExchange, error) {
	return c.exchangeResultWithOriginal(ctx, target, form, Secret{})
}

func (c *DirectClient) exchangeResultWithOriginal(ctx context.Context, target string, form url.Values, original Secret) (*ClientExchange, error) {
	fields, err := c.request(ctx, target, form, 65536)
	if err != nil {
		return nil, err
	}
	t, err := c.parseIssuedToken(ctx, fields, original)
	if err != nil {
		return nil, err
	}
	return &ClientExchange{Token: t, Raw: fields}, nil
}

func (c *DirectClient) parseIssuedToken(ctx context.Context, fields map[string]json.RawMessage, original Secret) (*ClientToken, error) {
	var err error
	if _, ok := fields["error"]; ok {
		return nil, errors.New("error member in successful token response")
	}
	access, err := NewSecret(memberString(fields, "access_token"))
	if err != nil {
		return nil, errors.New("invalid access token")
	}
	t := &ClientToken{AccessToken: access, TokenType: memberString(fields, "token_type")}
	wantType := "Bearer"
	if c.options.DPoPKey != nil {
		wantType = "DPoP"
	}
	if t.AccessToken.IsEmpty() || !strings.EqualFold(t.TokenType, wantType) {
		return nil, errors.New("unexpected access token type")
	}
	if raw, ok := fields["id_token"]; ok {
		if json.Unmarshal(raw, &t.IDToken) != nil || t.IDToken.IsEmpty() {
			return nil, ErrInvalidIDToken
		}
		if err := c.validateIssuedIDToken(ctx, t.IDToken.Expose(), original); err != nil {
			return nil, err
		}
	}
	if raw, ok := fields["refresh_token"]; ok {
		if err := json.Unmarshal(raw, &t.RefreshToken); err != nil || t.RefreshToken.IsEmpty() {
			return nil, errors.New("invalid refresh token")
		}
	}
	if val, ok := fields["scope"]; ok {
		var scope string
		if len(val) == 0 || val[0] != '"' || json.Unmarshal(val, &scope) != nil {
			return nil, errors.New("invalid token scope")
		}
		t.Scope, err = ParseScope(scope)
		if err != nil {
			return nil, upstreamError("invalid_scope", "invalid token scope", err)
		}
	}
	if v, ok := fields["expires_in"]; ok {
		var seconds *int64
		if err := json.Unmarshal(v, &seconds); err != nil || seconds == nil || *seconds < 0 || *seconds > int64((time.Duration(1<<63-1))/time.Second) {
			return nil, errors.New("invalid expires_in")
		}
		t.ExpiresAt = new(c.options.Clock().Add(time.Duration(*seconds) * time.Second))
	}
	return t, nil
}

// Introspect requests an RFC 7662 response. Callers making authorization
// decisions must check active, token type, time, resource and sender binding.
func (c *DirectClient) Introspect(ctx context.Context, token string) (result map[string]json.RawMessage, failure error) {
	return c.introspect(ctx, token, 65536)
}

func (c *DirectClient) introspect(ctx context.Context, token string, limit int64) (result map[string]json.RawMessage, failure error) {
	defer finishClientExchange(ctx, &failure)
	if c.options.ClientSecret.IsEmpty() {
		return nil, upstreamError("invalid_client", "introspection requires client authentication", nil)
	}
	target, err := c.endpoint(ctx, "introspection_endpoint", c.options.IntrospectionEndpoint)
	if err != nil {
		return nil, err
	}
	return c.request(ctx, target, url.Values{"token": {token}}, limit)
}
