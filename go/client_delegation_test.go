package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDelegatedClient(t *testing.T) {
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := oauth2.NewScope("read")
	secret := oauth2.MustSecret("subject-token")
	verifier := oauth2.DPoPVerifier{Clock: time.Now, Replay: oauth2.NewMemoryDPoPReplayStore(time.Now)}
	proof := func(r *http.Request, nonce string, resource bool) {
		access := ""
		if resource {
			access = strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
		}
		if checked, err := verifier.Verify(r.Context(), r.Header.Get("DPoP"), r.Method, "https://"+r.Host+r.URL.Path, access, key.Thumbprint()); err != nil || checked != key.Thumbprint() {
			t.Error("incorrect proof key, target or credential")
		}
		t.Helper()
		parts := strings.Split(r.Header.Get("DPoP"), ".")
		if len(parts) != 3 {
			t.Error("missing proof")
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(payload, &claims) != nil {
			t.Error("invalid proof")
			return
		}
		n, _ := claims["nonce"].(string)
		if n != nonce || (claims["ath"] != nil) != resource {
			t.Error("wrong proof context")
		}
	}
	var origins []string
	for _, org := range []string{"first", "second"} {
		api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "/private", http.StatusFound)
				return
			}
			if r.URL.Path != "/"+org || r.Header.Get("Authorization") != "DPoP "+org {
				t.Error("wrong delegated audience")
			}
			data, _ := io.ReadAll(r.Body)
			if string(data) != "body" {
				t.Error("missing replayed body")
			}
			if strings.Contains(r.Header.Get("DPoP"), " ") {
				t.Error("malformed proof")
			}
			parts := strings.Split(r.Header.Get("DPoP"), ".")
			if len(parts) != 3 {
				t.Error("missing proof")
				w.WriteHeader(400)
				return
			}
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			if !strings.Contains(string(raw), `"nonce"`) {
				proof(r, "", true)
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.Header().Set("DPoP-Nonce", "resource")
				w.WriteHeader(401)
				return
			}
			proof(r, "resource", true)
			if r.URL.Query().Has("repeat") {
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.Header().Set("DPoP-Nonce", "again")
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(204)
		}))
		defer api.Close()
		origins = append(origins, api.URL)
	}
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "" || r.FormValue("grant_type") != string(oauth2.TokenExchangeGrantType) || !secret.EqualString(r.FormValue("subject_token")) || r.FormValue("scope") != "read" {
			t.Error("missing exchange input")
		}
		if r.URL.Path == "/refuse" {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid_request"}`)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/private", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/token" {
			parts := strings.Split(r.Header.Get("DPoP"), ".")
			if len(parts) != 3 {
				t.Error("missing token proof")
				w.WriteHeader(400)
				return
			}
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			if !strings.Contains(string(raw), `"nonce"`) {
				proof(r, "", false)
				w.Header().Set("DPoP-Nonce", "issuer")
				w.WriteHeader(400)
				io.WriteString(w, `{"error":"use_dpop_nonce"}`)
				return
			}
			proof(r, "issuer", false)
		}
		result := map[string]string{"issued_token_type": oauth2.AccessTokenType, "scope": "read", "token_type": "DPoP", "access_token": "first"}
		if r.FormValue("resource") == origins[1] {
			result["access_token"] = "second"
		}
		switch r.URL.Path {
		case "/bearer":
			result["token_type"] = "Bearer"
		case "/scope":
			result["scope"] = "admin"
		case "/type":
			delete(result, "issued_token_type")
		case "/token":
		default:
			t.Error("followed redirect")
		}
		json.NewEncoder(w).Encode(result)
	}))
	defer issuer.Close()
	client := func(path string) *oauth2.DirectClient {
		c, e := oauth2.NewDirectClient(oauth2.DirectClientOptions{ClientID: "service", ClientSecret: oauth2.MustSecret("credential"), Clock: time.Now, HTTPClient: issuer.Client(), DPoPKey: key, TokenEndpoint: issuer.URL + path})
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	c := client("/token")
	o := oauth2.DelegatedTokenOptions{SubjectToken: secret, Scope: scope, ResourceOrigin: origins[0]}
	for _, path := range []string{"/refuse", "/redirect", "/bearer", "/scope", "/type"} {
		delegated, e := client(path).ExchangeDelegatedToken(t.Context(), o)
		var failure *oauth2.Error
		if delegated != nil || !errors.As(e, &failure) || !failure.IsUpstream() {
			t.Errorf("%s: expected typed refusal", path)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := c.ExchangeDelegatedToken(ctx, o); !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation lost")
	}
	for i, org := range []string{"first", "second"} {
		o.ResourceOrigin = origins[i]
		d, e := c.ExchangeDelegatedToken(t.Context(), o)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(fmt.Sprintf("%#v", d), org) {
			t.Fatal("printed credential")
		}
		req, _ := http.NewRequest("POST", origins[i]+"/"+org, strings.NewReader("body"))
		res, e := d.Do(t.Context(), req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 204 || req.Header.Get("Authorization") != "" || res.Request.Header.Get("Authorization") != "" {
			t.Fatal("unexpected response")
		}
		for _, replayable := range []bool{false, true} {
			request, _ := http.NewRequest("POST", origins[i]+"/"+org+"?repeat", strings.NewReader("body"))
			if !replayable {
				request.GetBody = nil
			}
			denied, e := d.Do(t.Context(), request)
			if e != nil {
				t.Fatal(e)
			}
			denied.Body.Close()
			if denied.StatusCode != 401 || (denied.Header.Get("DPoP-Nonce") == "again") != replayable {
				t.Fatal("nonce retry bound not enforced")
			}
		}
		for _, target := range []string{origins[1-i] + "/" + org, origins[i] + "/redirect"} {
			bad, _ := http.NewRequest("GET", target, nil)
			if _, e := d.Do(t.Context(), bad); e == nil {
				t.Fatal("unexpected delegation")
			}
		}
	}
}

// Exercise the production grant and memory store behind local consent. A
// subject can delegate into its own organization only.
func TestDelegationChecksLocalConsent(t *testing.T) {
	store, subject, clock := memoryFixtureAt(t, time.Now)
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	v := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock)}
	policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	svc := oauth2.ServerServices{Clock: clock, Tokens: store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}, ResourcePolicy: func(_ context.Context, _ oauth2.GrantSubject, r string, _ oauth2.GrantType) (bool, error) {
		return r == "https://a.example" || r == "https://b.example", nil
	}}
	consent := map[string]string{"u1": "https://a.example", "u2": "https://b.example"}
	grant := oauth2.TokenExchangeGrant{MayAct: func(_ context.Context, c oauth2.TokenExchangeContext) (bool, error) {
		return consent[c.User.UserID()] == c.Resource, nil
	}}
	auth := &oauth2.AuthenticatedClient{Method: oauth2.AuthClientSecretBasic, Registration: &oauth2.RegisteredClient{Client: subject.Client}}
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != oauth2.BasicAuth("app", "secret") || r.ParseForm() != nil {
			w.WriteHeader(401)
			return
		}
		bound, err := v.Verify(r.Context(), r.Header.Get("DPoP"), r.Method, "https://"+r.Host+r.URL.Path, "", key.Thumbprint())
		if err != nil {
			t.Error(err)
			w.WriteHeader(401)
			return
		}
		result, err := grant.Exchange(r.Context(), svc, auth, oauth2.GrantRequest{Form: r.PostForm, Confirmation: &oauth2.Confirmation{Thumbprint: bound}})
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": oauth2.ProtocolError(err).Code()})
			return
		}
		if result.Resource != r.FormValue("resource") || result.Confirmation == nil || result.Confirmation.Thumbprint != bound {
			t.Error("binding lost")
		}
		json.NewEncoder(w).Encode(map[string]string{"issued_token_type": oauth2.AccessTokenType, "access_token": result.AccessToken.Expose(), "token_type": "DPoP", "scope": result.Scope.String()})
	}))
	defer issuer.Close()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: issuer.URL + "/token", HTTPClient: issuer.Client(), Clock: clock, DPoPKey: key, ClientID: "app", ClientSecret: oauth2.MustSecret("secret")})
	if err != nil {
		t.Fatal(err)
	}
	for id, resource := range consent {
		subject.User = applicationUser{id, "user"}
		expires := clock().Add(time.Minute)
		original := oauth2.MustSecret("presented-" + id)
		if err := store.Save(t.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: subject, ExpiresAt: &expires}, AccessToken: original}); err != nil {
			t.Fatal(err)
		}
		for _, r := range consent {
			delegated, e := c.ExchangeDelegatedToken(t.Context(), oauth2.DelegatedTokenOptions{SubjectToken: original, ResourceOrigin: r, Scope: subject.Scope})
			if (r == resource) != (e == nil && delegated != nil) {
				t.Fatalf("consent mismatch for %s, %s: %v", id, r, e)
			}
			if r != resource && (e == nil || delegated != nil) {
				t.Fatal("cross-organization grant")
			}
		}
		if saved, e := store.GetToken(t.Context(), original.Expose()); e != nil || saved == nil || saved.User.UserID() != id {
			t.Fatal("original session changed")
		}
	}
}
