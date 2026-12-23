package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

type funcGrant struct {
	name  oauth2.GrantType
	calls int
	fn    func(context.Context, oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) (*oauth2.Token, error)
}

func (g *funcGrant) GrantType() oauth2.GrantType { return g.name }
func (g *funcGrant) Exchange(ctx context.Context, s oauth2.ServerServices, c *oauth2.AuthenticatedClient, r oauth2.GrantRequest) (*oauth2.Token, error) {
	g.calls++
	return g.fn(ctx, s, c, r)
}

func extensionTokenServer(t *testing.T, g *funcGrant, responses map[oauth2.GrantType]oauth2.GrantResponseOptions) *oauth2.AuthorizationServer {
	t.Helper()
	store, _, clock := memoryFixture(t)
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer:              "https://issuer.test",
		Services:            oauth2.ServerServices{Clients: &grantRegistry{names: []oauth2.GrantType{g.name}}, Tokens: store, Clock: clock},
		Extras:              []oauth2.ServerGrant{g},
		ExtraGrantResponses: responses,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func postExtensionGrant(t *testing.T, server *oauth2.AuthorizationServer, form url.Values) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.SetBasicAuth("web", "secret")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	server.ServeHTTP(w, req)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(w.Body.String(), err)
	}
	return w.Code, body
}

func issueFromExtension(ctx context.Context, s oauth2.ServerServices, c *oauth2.AuthenticatedClient, r oauth2.GrantRequest) (*oauth2.Token, error) {
	tok, err := s.GenerateToken(ctx, oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: c.Registration.Client}}, oauth2.TokenGenerationOptions{})
	if err != nil {
		return nil, err
	}
	if err := r.PrepareResponse(tok); err != nil {
		return nil, err
	}
	return tok, s.Tokens.Save(ctx, *tok)
}

func TestExtensionGrantWithoutAnAccessTokenIsAServerError(t *testing.T) {
	for name, fn := range map[string]func(context.Context, oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) (*oauth2.Token, error){
		"no token": func(context.Context, oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) (*oauth2.Token, error) {
			return nil, nil
		},
		"empty access token": func(context.Context, oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) (*oauth2.Token, error) {
			return &oauth2.Token{}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := &funcGrant{name: "urn:example:grant", fn: fn}
			status, body := postExtensionGrant(t, extensionTokenServer(t, g, nil), url.Values{"grant_type": {string(g.name)}})
			if status != 500 || body["error"] != "server_error" || body["access_token"] != nil || g.calls != 1 {
				t.Fatal(status, body, g.calls)
			}
		})
	}
}

func TestExtensionGrantNamesItsIssuedTokenType(t *testing.T) {
	g := &funcGrant{name: "urn:example:grant", fn: issueFromExtension}
	server := extensionTokenServer(t, g, map[oauth2.GrantType]oauth2.GrantResponseOptions{g.name: {IssuedTokenType: "urn:example:result"}})
	status, body := postExtensionGrant(t, server, url.Values{"grant_type": {string(g.name)}})
	if status != 200 || body["issued_token_type"] != "urn:example:result" || body["access_token"] == nil {
		t.Fatal(status, body)
	}
	plain := &funcGrant{name: "urn:example:plain", fn: issueFromExtension}
	status, body = postExtensionGrant(t, extensionTokenServer(t, plain, nil), url.Values{"grant_type": {string(plain.name)}})
	if _, named := body["issued_token_type"]; status != 200 || named {
		t.Fatal(status, body)
	}
}

func TestExtensionGrantReadsResourceItself(t *testing.T) {
	var seen []string
	g := &funcGrant{name: "urn:example:grant", fn: func(ctx context.Context, s oauth2.ServerServices, c *oauth2.AuthenticatedClient, r oauth2.GrantRequest) (*oauth2.Token, error) {
		seen = r.Form["resource"]
		return issueFromExtension(ctx, s, c, r)
	}}
	status, body := postExtensionGrant(t, extensionTokenServer(t, g, nil), url.Values{"grant_type": {string(g.name)}, "resource": {"https://api.example"}})
	if status != 200 || body["access_token"] == nil || len(seen) != 1 || seen[0] != "https://api.example" {
		t.Fatal(status, body, seen)
	}
}
