package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

func Example_chiIssuer() {
	const origin = "https://issuer.example"
	clients, err := oauthtest.NewDirectory(context.Background(), nil, nil, identity.PBKDF2PasswordHasher{})
	if err != nil {
		panic(err)
	}
	tokens, err := oauth2.NewMemoryTokenStore(time.Now, clients.ModelLookup())
	if err != nil {
		panic(err)
	}
	endpoints := map[oauth2.ServerEndpoint]string{}
	for _, endpoint := range oauth2.ServerEndpoints() {
		if endpoint != oauth2.EndpointMetadata {
			endpoints[endpoint] = "/oauth" + string(endpoint)
		}
	}
	issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: origin, Endpoints: endpoints,
		Services:          oauth2.ServerServices{Clock: time.Now, Clients: clients, Tokens: tokens},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
	if err != nil {
		panic(err)
	}
	router := chi.NewRouter()
	router.Handle(string(oauth2.EndpointMetadata), issuer)
	router.Mount("/oauth", issuer)
	get := func(url string) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		router.ServeHTTP(result, httptest.NewRequest(http.MethodGet, url, nil))
		return result
	}
	discovery := get(origin + "/.well-known/oauth-authorization-server")
	var metadata struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := json.NewDecoder(discovery.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(discovery.Code, metadata.TokenEndpoint)
	token := get(metadata.TokenEndpoint)
	fmt.Println(token.Code, token.Header().Get("Allow"))
	fmt.Println(get(origin + "/token").Code)
	// Output:
	// 200 https://issuer.example/oauth/token
	// 405 POST
	// 404
}
