package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func Example_discovery() {
	const origin = "https://issuer.example"
	server, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{Issuer: origin, Clock: time.Now})
	if err != nil {
		panic(err)
	}
	response, err := server.HTTPClient.Get(origin + "/.well-known/oauth-authorization-server")
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	var metadata struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(response.StatusCode, metadata.TokenEndpoint)
	// Output: 200 https://issuer.example/token
}

func Example_issuerRoutes() {
	issuer, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{Clock: time.Now})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/token", issuer)
	mux.Handle("/.well-known/oauth-authorization-server", issuer)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/token", "/health"} {
		req := httptest.NewRequest(http.MethodGet, "https://issuer.example"+path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		fmt.Println(path, rec.Code, rec.Header().Values("Allow"))
	}
	// Output:
	// /.well-known/oauth-authorization-server 200 []
	// /token 405 [POST]
	// /health 204 []
}

func Example_openIDDiscovery() {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		panic(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		panic(err)
	}
	server, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{
		Clock: time.Now, SigningKeys: keys,
	})
	if err != nil {
		panic(err)
	}
	response, err := server.HTTPClient.Get("https://issuer.example/.well-known/openid-configuration")
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	var metadata struct {
		Issuer string `json:"issuer"`
		Keys   string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		panic(err)
	}
	fmt.Println(response.StatusCode, metadata.Issuer, metadata.Keys)
	// Output: 200 https://issuer.example https://issuer.example/jwks
}
