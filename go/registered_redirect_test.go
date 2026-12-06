package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

type redirectRegistry struct {
	authRegistry
	uris []string
}

func (d *redirectRegistry) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != "app" {
		return nil, nil
	}
	return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType}, RedirectURIs: d.uris}, nil
}

func TestSingleRegisteredRedirect(t *testing.T) {
	const callback = "https://app.example/cb"
	const other = "https://other.example/cb"
	for _, tc := range []struct {
		name                string
		registered          []string
		authorize, redeem   *string
		changeRegistration  bool
		wantCode, wantToken bool
	}{
		{"omitted twice", []string{callback}, nil, nil, false, true, true},
		{"supplied twice", []string{callback}, new(callback), new(callback), false, true, true},
		{"supplied only on exchange", []string{callback}, nil, new(callback), false, true, false},
		{"absent only on exchange", []string{callback}, new(callback), nil, false, true, false},
		{"different on exchange", []string{callback}, new(callback), new(other), false, true, false},
		{"empty at exchange", []string{callback}, nil, new(""), false, true, false},
		{"registration changed", []string{callback}, nil, nil, true, true, false},
		{"multiple registrations", []string{callback, other}, nil, nil, false, false, false},
		{"wildcard registration", []string{"https://*.example.org/cb"}, nil, nil, false, false, false},
		{"empty supplied target", []string{callback}, new(""), nil, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, sub, clock := memoryFixture(t)
			directory := &redirectRegistry{uris: tc.registered}
			server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
				Issuer: "https://issuer.example", IsPublicSuffix: oauth2.IsPublicSuffix,
				Services: oauth2.ServerServices{Clock: clock, Tokens: store, AuthorizationCodes: store, Clients: directory},
				AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(_ context.Context, _ *http.Request, prompt oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
					if !tc.wantCode || prompt.RedirectURI != callback {
						t.Fatalf("unexpected approval for %q", prompt.RedirectURI)
					}
					return oauth2.AuthorizationApproval{User: sub.User, Scope: prompt.Scope}, nil
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			verifier := oauth2.NewVerifier()
			q := url.Values{"response_type": {"code"}, "client_id": {"app"}, "state": {"bound"}, "code_challenge": {oauth2.S256Challenge(verifier)}}
			if tc.authorize != nil {
				q.Set("redirect_uri", *tc.authorize)
			}
			w := httptest.NewRecorder()
			server.ServeHTTP(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
			if !tc.wantCode {
				if w.Code != 400 || w.Header().Get("Location") != "" {
					t.Fatal(w.Code, w.Header())
				}
				return
			}
			loc, err := w.Result().Location()
			if err != nil || w.Code != 302 || loc.Scheme+"://"+loc.Host+loc.Path != callback || loc.Query().Get("code") == "" {
				t.Fatal(w.Code, loc, err)
			}
			code := loc.Query().Get("code")
			saved, err := store.GetAuthorizationCode(t.Context(), code)
			if err != nil || saved == nil || saved.RedirectURI != callback || saved.RedirectURIOmitted != (tc.authorize == nil) {
				t.Fatal("incorrect redirect binding", err)
			}
			if tc.changeRegistration {
				directory.uris = []string{other}
			}
			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "code_verifier": {verifier}}
			if tc.redeem != nil {
				form.Set("redirect_uri", *tc.redeem)
			}
			req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w = httptest.NewRecorder()
			server.ServeHTTP(w, req)
			var result struct {
				Token string `json:"access_token"`
				Error string `json:"error"`
			}
			if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if tc.wantToken {
				if w.Code != 200 || result.Token == "" {
					t.Fatal(w.Code, result.Error)
				}
			} else if w.Code != 400 || result.Error != "invalid_grant" || result.Token != "" {
				t.Fatal(w.Code, result.Error)
			}
		})
	}
}
