package oauth2_test

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthcrypto"
	"github.com/udibo/oauth2/go/oauthtest"
)

const specIssuer = "https://issuer.example"

var specNow = time.Unix(1_800_000_000, 0)

func specClock() time.Time { return specNow }

type specConditions struct {
	code, device, keys, scopes, claims, dpop, endSession, acr bool
}

func (c specConditions) holds(name string) bool {
	switch name {
	case "authorization_code_grant", "challenge_methods":
		return c.code
	case "device_authorization":
		return c.device
	case "scopes_supported":
		return c.scopes
	case "claims_supported":
		return c.claims
	case "dpop":
		return c.dpop
	case "signing_keys":
		return c.keys
	case "end_session":
		return c.endSession
	case "acr_values":
		return c.acr
	}
	panic("unknown condition " + name)
}

func specServer(t *testing.T, c specConditions) *oauth2.AuthorizationServer {
	t.Helper()
	ctx := t.Context()
	secret := "secret"
	d, err := oauthtest.NewDirectory(ctx, nil, []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{Client: registeredClient("app"), GrantTypes: []oauth2.GrantType{oauth2.ClientCredentialsGrantType, oauth2.DeviceCodeGrantType}}, Secret: secret}}, identity.PBKDF2PasswordHasher{Iterations: 2})
	if err != nil {
		t.Fatal(err)
	}
	store, err := oauth2.NewMemoryTokenStore(specClock, d.ModelLookup())
	if err != nil {
		t.Fatal(err)
	}
	o := oauth2.AuthorizationServerOptions{Issuer: specIssuer, Services: oauth2.ServerServices{Clients: d, Tokens: store, AuthorizationCodes: store, DeviceCodes: store, RefreshTokens: store, Clock: specClock}, ClientCredentials: &oauth2.ClientCredentialsGrant{}, RefreshToken: &oauth2.RefreshTokenGrant{}}
	if c.code {
		o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{}, nil
		}}
	}
	if c.device {
		o.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: specIssuer + "/device"}
	}
	if c.keys {
		key, err := oauth2.GenerateSigningKey("ES256")
		if err != nil {
			t.Fatal(err)
		}
		if o.SigningKeys, err = oauth2.NewSigningKeys(key); err != nil {
			t.Fatal(err)
		}
	}
	if c.scopes {
		o.Scopes = []string{"openid", "read"}
	}
	if c.claims {
		o.ClaimsSupported = []string{"sub", "email"}
	}
	if c.dpop {
		o.Replay = oauth2.NewMemoryDPoPReplayStore(specClock)
	}
	if c.endSession {
		o.EndSession = func(context.Context, *http.Request, string) error { return nil }
	}
	if c.acr {
		o.ACRValues = []string{"urn:example:mfa"}
	}
	s, err := oauth2.NewAuthorizationServer(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serve(h http.Handler, method, path string, body io.Reader, header http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, specIssuer+path, body)
	maps.Copy(r.Header, header)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func metadata(t *testing.T, h http.Handler, path string) (map[string]json.RawMessage, http.Header) {
	t.Helper()
	w := serve(h, "GET", path, nil, nil)
	if w.Code != 200 {
		t.Fatal(path, w.Code, w.Body.String())
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc, w.Header()
}

type specEndpoint struct {
	Key, Path     string
	Methods       []string
	MetadataField string `yaml:"metadata_field"`
}

func TestSpecEndpoints(t *testing.T) {
	var spec struct{ Endpoints []specEndpoint }
	loadSpec(t, "endpoints.yaml", &spec)
	all := specConditions{code: true, device: true, keys: true, endSession: true}
	s := specServer(t, all)
	doc, _ := metadata(t, s, "/.well-known/oauth-authorization-server")
	served := map[string]bool{}
	for _, e := range oauth2.ServerEndpoints() {
		served[string(e)] = true
	}
	if len(served) != len(spec.Endpoints) {
		t.Fatalf("Go serves %d endpoints, the spec lists %d", len(served), len(spec.Endpoints))
	}
	for _, e := range spec.Endpoints {
		t.Run(e.Key, func(t *testing.T) {
			if !served[e.Path] {
				t.Fatal("not served at", e.Path)
			}
			if got := s.EndpointURL(oauth2.ServerEndpoint(e.Path)); got != specIssuer+e.Path {
				t.Fatal("endpoint URL", got)
			}
			if e.MetadataField != "" {
				var advertised string
				if err := json.Unmarshal(doc[e.MetadataField], &advertised); err != nil || advertised != specIssuer+e.Path {
					t.Fatal("advertised", e.MetadataField, string(doc[e.MetadataField]))
				}
			}
			w := serve(s, "PUT", e.Path, nil, nil)
			allow := strings.Split(w.Header().Get("Allow"), ", ")
			allow = slices.DeleteFunc(allow, func(m string) bool { return m == "HEAD" && slices.Contains(e.Methods, "GET") })
			slices.Sort(allow)
			want := slices.Sorted(slices.Values(e.Methods))
			if w.Code != 405 || !slices.Equal(allow, want) {
				t.Fatal("unlisted method", w.Code, w.Header().Get("Allow"))
			}
		})
	}
}

func TestSpecMetadata(t *testing.T) {
	var spec struct {
		GrantTypeOrder []string `yaml:"grant_type_order"`
		Conditions     []struct{ Name string }
		Fields         []struct {
			Name  string
			When  []string
			Value any
		}
	}
	loadSpec(t, "metadata.yaml", &spec)
	all := specConditions{true, true, true, true, true, true, true, true}
	for _, c := range []specConditions{{}, {code: true, keys: true}, {keys: true, endSession: true, acr: true}, {device: true, dpop: true, scopes: true}, all} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			s := specServer(t, c)
			doc, header := metadata(t, s, "/.well-known/oauth-authorization-server")
			if header.Get("Cache-Control") != "no-store" {
				t.Fatal("discovery Cache-Control", header.Get("Cache-Control"))
			}
			want := map[string]bool{}
			for _, f := range spec.Fields {
				if !slices.ContainsFunc(f.When, func(w string) bool { return !c.holds(w) }) {
					want[f.Name] = true
					if f.Value != nil {
						expected, _ := json.Marshal(f.Value)
						var got any
						if err := json.Unmarshal(doc[f.Name], &got); err != nil {
							t.Fatal(f.Name, err)
						}
						normalized, _ := json.Marshal(got)
						if string(normalized) != string(expected) {
							t.Error(f.Name, string(doc[f.Name]), string(expected))
						}
					}
				}
			}
			if got := slices.Sorted(maps.Keys(doc)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
				t.Fatalf("fields %v, want %v", got, slices.Sorted(maps.Keys(want)))
			}
			if c.keys {
				oidc, _ := metadata(t, s, "/.well-known/openid-configuration")
				if !maps.EqualFunc(oidc, doc, func(a, b json.RawMessage) bool { return string(a) == string(b) }) {
					t.Fatal("the two documents differ")
				}
			} else {
				for _, path := range []string{"/.well-known/openid-configuration", "/jwks"} {
					w := serve(s, "GET", path, nil, nil)
					var body struct{ Error string }
					if w.Code != 404 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "not_found" {
						t.Fatal(path, w.Code, w.Body.String())
					}
				}
			}
		})
	}
	s := specServer(t, all)
	doc, _ := metadata(t, s, "/.well-known/oauth-authorization-server")
	var grants []string
	if err := json.Unmarshal(doc["grant_types_supported"], &grants); err != nil {
		t.Fatal(err)
	}
	order := slices.DeleteFunc(slices.Clone(spec.GrantTypeOrder), func(g string) bool { return !slices.Contains(grants, g) })
	if !slices.Equal(grants, order) {
		t.Fatal("grant order", grants, spec.GrantTypeOrder)
	}
	for _, c := range spec.Conditions {
		all.holds(c.Name)
	}
}

func TestSpecErrors(t *testing.T) {
	var spec struct {
		Errors []struct {
			Code, Title        string
			Status             int
			DefaultDescription string `yaml:"default_description"`
			BearerChallenge    bool   `yaml:"bearer_challenge"`
			DPoPChallenge      bool   `yaml:"dpop_challenge"`
		}
	}
	loadSpec(t, "errors.yaml", &spec)
	for _, e := range spec.Errors {
		t.Run(e.Code, func(t *testing.T) {
			got, err := oauth2.NewError(oauth2.ErrorOptions{Code: e.Code})
			if err != nil || got.StatusCode() != e.Status || got.Code() != e.Code {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			if err := got.Write(w, oauth2.ProblemDetailsFormat); err != nil {
				t.Fatal(err)
			}
			var problem struct{ Title, Detail string }
			if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || problem.Title != e.Title || problem.Detail != e.DefaultDescription {
				t.Fatal(w.Body.String())
			}
			w = httptest.NewRecorder()
			if err := got.Write(w, oauth2.OAuthFormat); err != nil {
				t.Fatal(err)
			}
			var body struct {
				Error       string
				Description string `json:"error_description"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error != e.Code || body.Description != e.DefaultDescription {
				t.Fatal(w.Body.String())
			}
		})
	}
	if _, err := oauth2.NewError(oauth2.ErrorOptions{Code: "not_in_the_spec"}); err == nil {
		t.Fatal("built an error code the spec does not list")
	}
}

func TestSpecDefaults(t *testing.T) {
	var spec struct {
		Defaults []struct {
			Name  string
			Value any
		}
	}
	loadSpec(t, "defaults.yaml", &spec)
	want := map[string]string{}
	for _, d := range spec.Defaults {
		want[d.Name] = fmt.Sprint(d.Value)
	}
	got := map[string]string{}
	seconds := func(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }
	ctx := t.Context()

	issue, err := oauth2.NewAuthorizationCodeIssuer(specClock, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, codeExpiry, err := issue(ctx, oauth2.GrantSubject{})
	if err != nil {
		t.Fatal(err)
	}
	got["authorization_code_lifetime"] = seconds(codeExpiry.Sub(specNow))
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: specClock})
	if err != nil {
		t.Fatal(err)
	}
	access, _ := policy.AccessTokenExpiresAt(ctx, oauth2.GrantSubject{})
	refresh, _ := policy.RefreshTokenExpiresAt(ctx, oauth2.GrantSubject{})
	got["access_token_lifetime"] = seconds(access.Sub(specNow))
	got["refresh_token_lifetime"] = seconds(refresh.Sub(specNow))

	s := specServer(t, specConditions{device: true, keys: true})
	basic := http.Header{"Authorization": {oauth2.BasicAuth("app", "secret")}, "Content-Type": {"application/x-www-form-urlencoded"}}
	w := serve(s, "POST", "/device_authorization", strings.NewReader("scope="), basic)
	var device struct{ ExpiresIn, Interval int64 }
	if err := json.Unmarshal(w.Body.Bytes(), &struct {
		ExpiresIn *int64 `json:"expires_in"`
		Interval  *int64 `json:"interval"`
	}{&device.ExpiresIn, &device.Interval}); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	got["device_code_lifetime"] = strconv.FormatInt(device.ExpiresIn, 10)
	got["device_code_interval"] = strconv.FormatInt(device.Interval, 10)
	got["pbkdf2_iterations"] = strconv.Itoa(identity.DefaultPasswordIterations)
	got["pbkdf2_legacy_iterations"] = strconv.Itoa(identity.LegacyPasswordIterations)
	got["max_request_body_bytes"] = largestAccepted(t, func(n int) bool {
		w := serve(s, "POST", "/token", strings.NewReader("grant_type=client_credentials&x="+strings.Repeat("a", n-len("grant_type=client_credentials&x="))), basic)
		return w.Code != http.StatusRequestEntityTooLarge
	}, 65536)
	got["max_token_body_bytes"] = largestAccepted(t, func(n int) bool { return resourceFormAccepted(t, n) }, 16384)
	got["max_response_bytes"] = largestAccepted(t, func(n int) bool { return introspectionAccepted(t, n) }, 65536)
	got["max_key_set_bytes"] = largestAccepted(t, func(n int) bool { return discoveryAccepted(t, n) }, 262144)
	got["max_id_token_bytes"] = strconv.Itoa(oauth2.DefaultMaxIDTokenBytes)
	got["max_access_token_bytes"] = strconv.Itoa(oauth2.DefaultMaxAccessTokenBytes)
	got["resource_server_clock_skew"] = seconds(resourceSkew(t))
	got["jwks_token_reader_clock_skew"] = seconds(jwksSkew(t))
	got["id_token_clock_tolerance"] = seconds(oauth2.DefaultIDTokenClockTolerance)
	got["request_timeout"] = seconds(oauth2.SpecRequestTimeout)
	defaultReader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: specIssuer, Audience: "api", Clock: specClock, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil }}})
	if err != nil {
		t.Fatal(err)
	}
	got["jwks_fetch_timeout"] = seconds(oauth2.SpecJWKSFetchTimeout(defaultReader))
	got["realm"] = resourceRealm(t)
	_, header := metadata(t, s, "/.well-known/oauth-authorization-server")
	got["discovery_cache_control"] = header.Get("Cache-Control")
	got["jwks_cache_control"] = serve(s, "GET", "/jwks", nil, nil).Header().Get("Cache-Control")
	if !maps.Equal(got, want) {
		for name := range want {
			if got[name] != want[name] {
				t.Errorf("%s: Go %q, spec %q", name, got[name], want[name])
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("%s is not in the spec", name)
			}
		}
	}
}

// largestAccepted checks that size is accepted and size+1 is not, and
// returns size as text so a mismatch reports the spec's value.
func largestAccepted(t *testing.T, accepted func(int) bool, size int) string {
	t.Helper()
	if !accepted(size) {
		return "below " + strconv.Itoa(size)
	}
	if accepted(size + 1) {
		return "above " + strconv.Itoa(size)
	}
	return strconv.Itoa(size)
}

func resourceHandler(t *testing.T, o oauth2.ResourceServerOptions) http.Handler {
	t.Helper()
	o.Clock = specClock
	if o.Services == nil {
		o.Services = &oauth2.ResourceContext{Tokens: staticReader{}}
	}
	h, err := oauth2.NewResourceHandler(o, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type staticReader struct{ expiresAt *time.Time }

func (r staticReader) GetToken(_ context.Context, access string) (*oauth2.Token, error) {
	if access != "live" {
		return nil, nil
	}
	return &oauth2.Token{AccessToken: oauth2.MustSecret(access), AccessTokenRequest: oauth2.AccessTokenRequest{ExpiresAt: r.expiresAt, GrantSubject: oauth2.GrantSubject{Client: registeredClient("app")}}}, nil
}

func resourceFormAccepted(t *testing.T, size int) bool {
	h := resourceHandler(t, oauth2.ResourceServerOptions{})
	prefix := "access_token=live&pad="
	body := prefix + strings.Repeat("a", size-len(prefix))
	w := serve(h, "POST", "/api", strings.NewReader(body), http.Header{"Content-Type": {"application/x-www-form-urlencoded"}})
	return w.Code == 204
}

func resourceSkew(t *testing.T) time.Duration {
	expired := specNow
	h := resourceHandler(t, oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: staticReader{expiresAt: &expired}}})
	if serve(h, "GET", "/api", nil, http.Header{"Authorization": {"Bearer live"}}).Code == 204 {
		return -1
	}
	later := specNow.Add(time.Second)
	h = resourceHandler(t, oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: staticReader{expiresAt: &later}}})
	if serve(h, "GET", "/api", nil, http.Header{"Authorization": {"Bearer live"}}).Code != 204 {
		return -1
	}
	return 0
}

func resourceRealm(t *testing.T) string {
	h := resourceHandler(t, oauth2.ResourceServerOptions{})
	challenge := serve(h, "GET", "/api", nil, nil).Header().Get("WWW-Authenticate")
	_, rest, _ := strings.Cut(challenge, `realm="`)
	realm, _, _ := strings.Cut(rest, `"`)
	return realm
}

func paddedJSON(fields map[string]any, size int) string {
	b, _ := json.Marshal(fields)
	return string(b[:len(b)-1]) + strings.Repeat(" ", size-len(b)) + "}"
}

func introspectionAccepted(t *testing.T, size int) bool {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, paddedJSON(map[string]any{"active": false}, size))
	}))
	defer srv.Close()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{ClientID: "rs", ClientSecret: oauth2.MustSecret("secret"), IntrospectionEndpoint: srv.URL, Clock: specClock, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	r := &oauth2.IntrospectionTokenReader{Client: c, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil }}}
	_, err = r.GetToken(t.Context(), "opaque")
	return err == nil
}

func discoveryAccepted(t *testing.T, size int) bool {
	var origin string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, paddedJSON(map[string]any{"issuer": origin, "token_endpoint": origin + "/token"}, size))
	}))
	defer srv.Close()
	origin = srv.URL
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: origin, ClientID: "app", ClientSecret: oauth2.MustSecret("secret"), Clock: specClock, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Discover(t.Context())
	return err == nil
}

func jwksSkew(t *testing.T) time.Duration {
	key, err := oauth2.GenerateSigningKey("RS256")
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
	}))
	defer srv.Close()
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: specIssuer, Audience: "api", JWKSURL: srv.URL, HTTPClient: srv.Client(), Clock: specClock, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil }}})
	if err != nil {
		t.Fatal(err)
	}
	accepts := func(exp time.Time) bool {
		payload, _ := json.Marshal(map[string]any{"iss": specIssuer, "aud": "api", "sub": "app", "client_id": "app", "jti": "id", "iat": specNow.Add(-time.Hour).Unix(), "exp": exp.Unix()})
		token, err := oauthcrypto.SignRS256(key.Key.(*rsa.PrivateKey), "at+jwt", key.KeyID, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.GetToken(t.Context(), token)
		return err == nil && got != nil
	}
	// expiry.yaml: a JWT is expired once now reaches exp plus the skew.
	for skew := time.Duration(0); skew <= time.Minute; skew += time.Second {
		if !accepts(specNow.Add(-skew)) {
			return skew
		}
	}
	return -1
}
