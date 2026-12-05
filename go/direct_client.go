package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// DirectClientOptions configures a confidential or public client for a trusted
// issuer. Explicit endpoints are useful when discovery is unavailable.
type DirectClientOptions struct {
	// DPoPKey binds token and resource requests to an ES256 key.
	DPoPKey                              *DPoPKey
	Issuer, ClientID, ClientSecret       string
	TokenEndpoint, IntrospectionEndpoint string
	TokenEndpointAuthMethod              ClientAuthMethod
	Clock                                Clock
	DiscoveryCache                       DiscoveryCache
	HTTPClient                           *http.Client
	// AllowLoopbackHTTP permits HTTP only for a literal loopback IP.
	AllowLoopbackHTTP bool
	// DisallowPrivateNetwork restricts every connection to public Internet peers.
	DisallowPrivateNetwork bool
}

type DirectClient struct {
	options DirectClientOptions
	http    *http.Client
	cache   DiscoveryCache
}

// NewDirectClient validates the configured destinations before credentials
// can reach the network. Protocol requests do not follow redirects.
func NewDirectClient(o DirectClientOptions) (*DirectClient, error) {
	if o.ClientID == "" || o.Clock == nil {
		return nil, errors.New("client ID and clock required")
	}
	if o.Issuer == "" && o.TokenEndpoint == "" && o.IntrospectionEndpoint == "" {
		return nil, errors.New("issuer or explicit endpoint required")
	}
	if o.TokenEndpointAuthMethod == "" {
		if o.ClientSecret == "" {
			o.TokenEndpointAuthMethod = AuthNone
		} else {
			o.TokenEndpointAuthMethod = AuthClientSecretBasic
		}
	}
	switch o.TokenEndpointAuthMethod {
	case AuthNone:
		if o.ClientSecret != "" {
			return nil, errors.New("public client must omit the secret")
		}
	case AuthClientSecretBasic, AuthClientSecretPost:
		if o.ClientSecret == "" {
			return nil, errors.New("client authentication requires a secret")
		}
	default:
		return nil, errors.New("unknown client authentication method")
	}
	for _, value := range []string{o.Issuer, o.TokenEndpoint, o.IntrospectionEndpoint} {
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
		cache = NewMemoryDiscoveryCache(o.Clock, time.Hour, 100)
	}
	client := protocolHTTPClient(o.HTTPClient)
	if o.DisallowPrivateNetwork {
		if client.Transport != nil {
			return nil, errors.New("private network restrictions require the built-in transport")
		}
		client.Transport = publicTransport()
	}
	return &DirectClient{options: o, http: client, cache: cache}, nil
}

func protocolHTTPClient(source *http.Client) *http.Client {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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

func readMembers(body []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("invalid UTF-8 in JSON response")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil, err
		}
		key, ok := name.(string)
		if !ok {
			return nil, errors.New("invalid JSON member")
		}
		if _, exists := fields[key]; exists {
			return nil, errors.New("repeated JSON member")
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err = d.Token(); err != nil {
		return nil, err
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return fields, nil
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
				form.Set("client_secret", o.ClientSecret)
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
			req.Header.Set("Authorization", BasicAuth(c.options.ClientID, c.options.ClientSecret))
		}
	}
	bind := form != nil && form.Has("grant_type") && c.options.DPoPKey != nil
	nonce := ""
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
		if bind && attempt == 0 && (resp.StatusCode == 400 || resp.StatusCode == 401) {
			fields, _ := readMembers(body)
			nonces := resp.Header.Values("DPoP-Nonce")
			if len(nonces) == 1 && nonces[0] != "" && memberString(fields, "error") == "use_dpop_nonce" {
				nonce = nonces[0]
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
				e, _ := NewError(ErrorOptions{Code: code, Message: memberString(fields, "error_description")})
				return nil, e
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
func (c *DirectClient) Discover(ctx context.Context) (map[string]json.RawMessage, error) {
	issuer := strings.TrimSuffix(c.options.Issuer, "/")
	if issuer == "" {
		return nil, errors.New("missing issuer for endpoint discovery")
	}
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
		return nil, err
	}
	fields, err := readMembers(entry.Metadata)
	if err != nil {
		return nil, err
	}
	if strings.TrimSuffix(memberString(fields, "issuer"), "/") != issuer {
		return nil, errors.New("cached discovery issuer mismatch")
	}
	if err := validateEndpoints(fields, c.options.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	return fields, nil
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
	AccessToken, TokenType, Scope, RefreshToken, IDToken string
	ExpiresAt                                            *time.Time
}

// ClientCredentialsToken exchanges confidential-client credentials. An
// endpoint returning a sender-constrained token is refused until the client
// can present the corresponding proof.
func (c *DirectClient) ClientCredentialsToken(ctx context.Context, scope string) (*ClientToken, error) {
	if c.options.ClientSecret == "" {
		return nil, errors.New("client credentials grant requires a confidential client")
	}
	if _, err := ParseScope(scope); err != nil {
		return nil, err
	}
	target, err := c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	return c.exchange(ctx, target, form)
}

func (c *DirectClient) exchange(ctx context.Context, target string, form url.Values) (*ClientToken, error) {
	fields, err := c.request(ctx, target, form, 65536)
	if err != nil {
		return nil, err
	}
	if _, ok := fields["error"]; ok {
		return nil, errors.New("error member in successful token response")
	}
	t := &ClientToken{AccessToken: memberString(fields, "access_token"), TokenType: memberString(fields, "token_type"), Scope: memberString(fields, "scope")}
	wantType := "Bearer"
	if c.options.DPoPKey != nil {
		wantType = "DPoP"
	}
	if t.AccessToken == "" || !strings.EqualFold(t.TokenType, wantType) {
		return nil, errors.New("unexpected access token type")
	}
	if raw, ok := fields["id_token"]; ok {
		if json.Unmarshal(raw, &t.IDToken) != nil || t.IDToken == "" {
			return nil, errors.New("invalid ID token member")
		}
	}
	if raw, ok := fields["refresh_token"]; ok {
		if err := json.Unmarshal(raw, &t.RefreshToken); err != nil || t.RefreshToken == "" {
			return nil, errors.New("invalid refresh token")
		}
	}
	if val, ok := fields["scope"]; ok {
		var scope string
		if len(val) == 0 || val[0] != '"' || json.Unmarshal(val, &scope) != nil {
			return nil, errors.New("invalid token scope")
		}
		if _, err = ParseScope(scope); err != nil {
			return nil, err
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
func (c *DirectClient) Introspect(ctx context.Context, token string) (map[string]json.RawMessage, error) {
	if c.options.ClientSecret == "" {
		return nil, errors.New("introspection requires client authentication")
	}
	target, err := c.endpoint(ctx, "introspection_endpoint", c.options.IntrospectionEndpoint)
	if err != nil {
		return nil, err
	}
	return c.request(ctx, target, url.Values{"token": {token}}, 65536)
}
