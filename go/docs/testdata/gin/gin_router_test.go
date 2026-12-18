package routers_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	oauth2 "github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

type appID string

func (id appID) ClientID() string { return string(id) }

func Example_ginAuthorization() {
	const issuer = "https://issuer.example"
	const callback = "https://app.example/callback"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	server, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Issuer: issuer, Clock: time.Now, Grants: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
		Users:  []oauthtest.UserFixture{{User: tenant.User{ID: "42"}}},
		Scopes: []string{"notes:read", "notes:write"},
		Clients: []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{
			Client: appID("web"), Public: true, GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
			RedirectURIs: []string{callback},
		}}},
	})
	must(err)
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "web", Clock: time.Now, HTTPClient: server.HTTPClient,
	})
	must(err)
	read, err := oauth2.NewScope("notes:read")
	must(err)
	calls := 0
	notes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := oauth2.RequestToken(r.Context())
		if !ok || token.Client.ClientID() != "web" {
			panic("missing accepted client")
		}
		calls++
		w.WriteHeader(http.StatusOK)
	})
	protected := oauth2.ScopeRequirement{Required: read}.BearerHandler(server.Tokens, time.Now, notes)
	defer gin.SetMode(gin.Mode())
	gin.SetMode(gin.TestMode)
	app := gin.New()
	app.GET("/authorize", gin.WrapH(server))
	app.GET("/notes", gin.WrapH(protected))
	get := func(req *http.Request) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		app.ServeHTTP(result, req)
		return result
	}
	fmt.Println(get(httptest.NewRequest(http.MethodGet, issuer+"/notes", nil)).Code)
	for _, grant := range []string{"notes:write", "notes:read"} {
		scope, err := oauth2.NewScope(grant)
		must(err)
		flow, err := client.Authorize(ctx, callback, scope)
		must(err)
		request := httptest.NewRequest(http.MethodGet, flow.URL, nil)
		if request.URL.Query().Get("code_challenge_method") != "S256" {
			panic("expected S256")
		}
		result := get(request)
		if result.Code != http.StatusFound {
			panic("expected authorization redirect")
		}
		token, err := flow.Callback(ctx, result.Header().Get("Location"))
		must(err)
		req := httptest.NewRequest(http.MethodGet, issuer+"/notes", nil)
		req.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
		response := get(req)
		if response.Code == http.StatusForbidden && !strings.Contains(response.Header().Get("WWW-Authenticate"), "insufficient_scope") {
			panic("missing scope challenge")
		}
		fmt.Println(response.Code)
	}
	fmt.Println(calls)
	// Output:
	// 401
	// 403
	// 200
	// 1
}
