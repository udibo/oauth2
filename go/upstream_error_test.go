package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type failedTokenReader struct{ failure error }

func (r failedTokenReader) GetToken(context.Context, string) (*oauth2.Token, error) {
	return nil, r.failure
}

func TestUpstreamFailureBoundaries(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "foreign=credential")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"remote-sensitive","error_uri":"https://foreign.example/error"}`))
	}))
	defer endpoint.Close()
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: endpoint.URL, ClientID: "c", ClientSecret: oauth2.MustSecret("secret"), AllowLoopbackHTTP: true, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ClientCredentialsToken(t.Context(), oauth2.Scope{})
	var remote *oauth2.Error
	if !errors.As(err, &remote) || !remote.IsUpstream() || remote.Code() != "invalid_grant" {
		t.Fatal("client lost upstream error")
	}
	local, err := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_grant", Message: "local-sensitive"})
	if err != nil {
		t.Fatal(err)
	}
	_, localFailure := client.VerifyIDToken(t.Context(), nil, "")
	for name, cause := range map[string]error{"remote": remote, "locally detected client failure": localFailure, "wrapped remote": fmt.Errorf("service: %w", remote), "wrapped local": fmt.Errorf("service: %w", local)} {
		t.Run(name, func(t *testing.T) {
			e := oauth2.ProtocolError(cause)
			if e.Code() != "server_error" || !errors.Is(e, cause) {
				t.Fatal("endpoint conversion lost private cause or trusted service error")
			}
			h := oauth2.BearerHandler(failedTokenReader{cause}, clock, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("accepted failing reader") }))
			r := httptest.NewRequest("GET", "https://resource.example/", nil)
			r.Header.Set("Authorization", "Bearer sample")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 500 || strings.Contains(w.Body.String(), "sensitive") || strings.Contains(w.Body.String(), "invalid_grant") || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("service failure escaped resource boundary", w.Code)
			}
		})
	}
	for _, format := range []oauth2.ErrorFormat{oauth2.OAuthFormat, oauth2.ProblemDetailsFormat} {
		w := httptest.NewRecorder()
		if err = remote.Write(w, format); err != nil || w.Code != 500 || strings.Contains(w.Body.String(), "remote-sensitive") {
			t.Fatal("upstream serialization", err, w.Code)
		}
	}
	for _, tc := range []struct {
		result oauth2.CodeExchange
		err    error
	}{
		{err: remote}, {err: fmt.Errorf("store: %w", remote)}, {result: oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: remote}},
	} {
		result, failure := oauth2.SettleCodeExchange(tc.result, tc.err)
		if result.Kind == oauth2.Refused || failure == nil || !errors.Is(failure, remote) || oauth2.ProtocolError(failure).Code() != "server_error" {
			t.Fatal("an upstream refusal spent a code")
		}
	}
	if oauth2.ProtocolError(local) != local {
		t.Fatal("lost directly returned local refusal")
	}
	result, err := oauth2.SettleCodeExchange(oauth2.CodeExchange{}, fmt.Errorf("adapter: %w", local))
	if err == nil || !errors.Is(err, local) || oauth2.ProtocolError(err).Code() != "server_error" || result.Kind == oauth2.Refused {
		t.Fatal("wrapped refusal must preserve the cause without spending the code")
	}
}

func TestClientOperationsMarkUpstreamFailures(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(1000, 0) }
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "token_endpoint": srv.URL + "/token", "authorization_endpoint": srv.URL + "/authorize", "revocation_endpoint": srv.URL + "/revoke"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"token_type":"Bearer"}`)) })
	clientWith := func(o oauth2.DirectClientOptions) *oauth2.DirectClient {
		t.Helper()
		o.Clock, o.AllowLoopbackHTTP, o.ClientID = clock, true, "app"
		c, err := oauth2.NewDirectClient(o)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := clientWith(oauth2.DirectClientOptions{Issuer: srv.URL, ClientSecret: oauth2.MustSecret("secret")})
	public := clientWith(oauth2.DirectClientOptions{Issuer: srv.URL})
	refused := clientWith(oauth2.DirectClientOptions{Issuer: srv.URL, DisallowPrivateNetwork: true})
	timeout := clientWith(oauth2.DirectClientOptions{TokenEndpoint: srv.URL + "/timeout", ClientSecret: oauth2.MustSecret("secret"), HTTPClient: &http.Client{Timeout: 100 * time.Millisecond}})
	release := make(chan struct{})
	defer close(release)
	mux.HandleFunc("/timeout", func(http.ResponseWriter, *http.Request) { <-release })
	const redirect = "https://app.example/callback"
	pending, err := c.Authorize(ctx, redirect, oauth2.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	authorization, _ := url.Parse(pending.URL)
	store, err := oauth2.NewMemoryAuthRequestStorage(clock, 5)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://other.example/", nil)
	token := &oauth2.ClientToken{TokenType: "Bearer", AccessToken: oauth2.MustSecret("sample")}
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"discovery connection refused", func() error { _, err := refused.Discover(ctx); return err }},
		{"authorize", func() error { _, err := c.Authorize(ctx, "http://app.example/callback", oauth2.Scope{}); return err }},
		{"authorize with parameters", func() error {
			_, err := c.AuthorizeWithParams(ctx, redirect, oauth2.Scope{}, map[string]string{"state": "new"})
			return err
		}},
		{"stored authorize", func() error { _, err := c.AuthorizeStored(ctx, store, "", redirect, oauth2.Scope{}); return err }},
		{"callback state mismatch", func() error { _, err := pending.Callback(ctx, redirect+"?code=code&state=wrong"); return err }},
		{"callback issuer mismatch", func() error {
			_, err := pending.Callback(ctx, redirect+"?code=code&iss=wrong&state="+authorization.Query().Get("state"))
			return err
		}},
		{"stored callback", func() error { _, err := c.CallbackStored(ctx, store, "binding", redirect, redirect); return err }},
		{"client credentials malformed token", func() error { _, err := c.ClientCredentialsToken(ctx, oauth2.Scope{}); return err }},
		{"refresh", func() error { _, err := c.Refresh(ctx, "refresh"); return err }},
		{"refresh with scope", func() error { _, err := c.RefreshWithScope(ctx, "refresh", testScope(t, "read")); return err }},
		{"public introspection", func() error { _, err := public.Introspect(ctx, "token"); return err }},
		{"revocation", func() error { return c.Revoke(ctx, "token", "") }},
		{"bearer request", func() error { _, err := c.DoBearer(ctx, req, srv.URL, token); return err }},
		{"resource request", func() error { _, err := c.DoResource(ctx, req, srv.URL, token); return err }},
		{"resource with refresh", func() error { _, _, err := c.DoResourceWithRefresh(ctx, req, srv.URL, token); return err }},
		{"ID token verification", func() error { _, err := c.VerifyIDToken(ctx, token, ""); return err }},
		{"logout token verification", func() error { _, err := c.VerifyLogoutToken(ctx, "bad"); return err }},
		{"missing logout token", func() error {
			_, err := c.VerifyLogoutToken(ctx, "")
			if !errors.Is(err, oauth2.ErrInvalidLogoutToken) {
				t.Error("logout token cause lost")
			}
			return err
		}},
		{"logout", func() error { _, err := c.EndSessionURL(ctx, "http://app.example/bye", ""); return err }},
		{"transport timeout", func() error { _, err := timeout.ClientCredentialsToken(ctx, oauth2.Scope{}); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			e, ok := err.(*oauth2.Error)
			if !ok || !e.IsUpstream() {
				t.Fatalf("expected an upstream OAuth error, got %T", err)
			}
			if tc.name == "transport timeout" && (e.Code() != "temporarily_unavailable" || !errors.Is(e, context.DeadlineExceeded)) {
				t.Fatal("timeout classification or cause lost")
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.ClientCredentialsToken(cancelled, oauth2.Scope{}); err != context.Canceled {
		t.Fatalf("cancellation became %T", err)
	}
}

type passwordClients struct{ authRegistry }

func (r *passwordClients) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	reg, err := r.authRegistry.LookupClient(ctx, id)
	if reg != nil {
		reg.GrantTypes = []oauth2.GrantType{"password"}
	}
	return reg, err
}

func TestPasswordHookCannotRelayUpstreamError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="foreign"`)
		w.Header().Add("Set-Cookie", "foreign=credential")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"upstream-private","error_uri":"https://foreign.example/error"}`))
	}))
	defer upstream.Close()
	client := directFor(t, upstream.URL)
	store, _, clock := memoryFixture(t)
	for _, format := range []oauth2.ErrorFormat{oauth2.OAuthFormat, oauth2.ProblemDetailsFormat} {
		server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.test", ErrorFormat: format, Services: oauth2.ServerServices{Clock: clock, Clients: &passwordClients{}, Tokens: store}, Password: &oauth2.PasswordGrant{Authenticate: func(ctx context.Context, _ oauth2.Client, _, _ string) (oauth2.User, error) {
			_, err := client.ClientCredentialsToken(ctx, oauth2.Scope{})
			return nil, err
		}}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/token", strings.NewReader("grant_type=password&username=reader&password=pass"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("web", "secret")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		var body struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 500 || body.Error != "server_error" {
			t.Fatalf("unexpected token error for format %v: HTTP %d", format, w.Code)
		}
		if strings.Contains(w.Body.String(), "upstream-private") || strings.Contains(w.Body.String(), "foreign") || strings.Contains(w.Body.String(), "invalid_client") || w.Header().Get("Set-Cookie") != "" || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatal("upstream response escaped password hook")
		}
	}
}

type refusalClients struct {
	authRegistry
	refusal    error
	failLookup bool
}

func (c refusalClients) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	if c.failLookup {
		return nil, c.refusal
	}
	return c.authRegistry.LookupClient(ctx, id)
}
func (c refusalClients) VerifyClientSecret(context.Context, oauth2.Client, string) (bool, error) {
	return false, c.refusal
}

type refusalTokens struct {
	oauth2.TokenStore
	failure error
}

func (t refusalTokens) GetToken(context.Context, string) (*oauth2.Token, error) {
	return nil, t.failure
}

func TestFixedIssuerServiceRefusals(t *testing.T) {
	local, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "access_denied", Message: "service-marker", URI: "https://service-marker.example", Headers: http.Header{"X-Service-Marker": {"service-marker"}, "Location": {"https://service-marker.example"}}})
	internal, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "temporarily_unavailable", Headers: http.Header{"Retry-After": {"service-marker"}}})
	for _, failure := range []struct {
		name  string
		err   error
		fixed bool
	}{
		{"local refusal", local, true}, {"wrapped local", fmt.Errorf("wrapped: %w", local), false}, {"local operational", internal, false}, {"plain", errors.New("service-marker"), false},
	} {
		for _, endpoint := range []string{"client lookup", "secret check", "authorize", "introspect", "revoke"} {
			t.Run(failure.name+"/"+endpoint, func(t *testing.T) {
				store, _, clock := memoryFixture(t)
				var clients oauth2.ServerClients = &authRegistry{}
				var tokens oauth2.TokenStore = store
				switch endpoint {
				case "client lookup", "authorize":
					clients = refusalClients{refusal: failure.err, failLookup: true}
				case "secret check":
					clients = refusalClients{refusal: failure.err}
				default:
					tokens = refusalTokens{store, failure.err}
				}
				server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Clients: clients, Tokens: tokens, AuthorizationCodes: store, Clock: clock}, AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
					t.Fatal("unexpected approval")
					return oauth2.AuthorizationApproval{}, nil
				}}})
				if err != nil {
					t.Fatal(err)
				}
				var req *http.Request
				if endpoint == "authorize" {
					req = httptest.NewRequest("GET", "/authorize?client_id=web&redirect_uri=https%3A%2F%2Frp.example%2Fcb&response_type=code&state=state", nil)
				} else {
					path := "/" + endpoint
					if endpoint == "client lookup" || endpoint == "secret check" {
						path = "/token"
					}
					req = httptest.NewRequest("POST", path, strings.NewReader("token=sample&grant_type=client_credentials"))
					req.SetBasicAuth("web", "secret")
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				w := httptest.NewRecorder()
				server.ServeHTTP(w, req)
				if strings.Contains(w.Body.String()+fmt.Sprint(w.Header()), "service-marker") || w.Header().Get("Location") != "" {
					t.Fatal("service data escaped fixed response")
				}
				want, code := 500, "server_error"
				if failure.fixed {
					switch endpoint {
					case "client lookup", "secret check", "authorize":
						want, code = 401, "invalid_client"
					case "introspect":
						want, code = 200, ""
						if strings.TrimSpace(w.Body.String()) != `{"active":false}` {
							t.Fatal(w.Body.String())
						}
					case "revoke":
						want, code = 200, ""
						if w.Body.Len() != 0 {
							t.Fatal(w.Body.String())
						}
					}
				}
				var result struct {
					Error string `json:"error"`
				}
				if code != "" {
					if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
						t.Fatal(err)
					}
				}
				if w.Code != want || result.Error != code {
					t.Fatal(w.Code, result.Error, w.Body.String())
				}
			})
		}
	}
}

func TestCanceledAuthenticationRemainsCanceled(t *testing.T) {
	reg := refusalClients{refusal: context.Canceled, failLookup: true}
	if _, err := oauth2.AuthenticateClient(t.Context(), reg, nil, url.Values{"client_id": {"web"}}); err != context.Canceled {
		t.Fatalf("client authentication returned %v", err)
	}
}

func TestApplicationHeaderFilter(t *testing.T) {
	for _, code := range []string{"temporarily_unavailable", "use_dpop_nonce", "invalid_request"} {
		local, err := oauth2.NewError(oauth2.ErrorOptions{Code: code, Headers: http.Header{"Retry-After": {"5"}, "DPoP-Nonce": {"nonce"}, "Set-Cookie": {"a=1", "b=2"}, "Location": {"/other"}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, format := range []oauth2.ErrorFormat{oauth2.OAuthFormat, oauth2.ProblemDetailsFormat} {
			reply := httptest.NewRecorder()
			public := oauth2.ProtocolError(local)
			if err := public.Write(reply, format); err != nil {
				t.Fatal(err)
			}
			h := reply.Header()
			if !errors.Is(public, local) || h.Get("Location") != "" || len(h.Values("Set-Cookie")) != 0 || (h.Get("Retry-After") != "") != (code == "temporarily_unavailable") || (h.Get("DPoP-Nonce") != "") != (code == "use_dpop_nonce") {
				t.Fatalf("%s headers %v", code, h)
			}
			direct := httptest.NewRecorder()
			if err := local.Write(direct, format); err != nil || len(direct.Header().Values("Set-Cookie")) != 2 {
				t.Fatalf("mutated original response headers: %v", err)
			}
		}
	}
}
