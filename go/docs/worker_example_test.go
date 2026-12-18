package docs_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func workerModels() oauth2.ModelLookup {
	return oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if id == "reports-worker" {
				return serviceClient(id), nil
			}
			return nil, nil
		},
		User: func(context.Context, string) (oauth2.User, error) { return nil, nil },
	}
}

func workerIssuer(clock oauth2.Clock, format string, credential oauth2.Secret) *httptest.Server {
	registry := clientRegistry{clients: map[string]*oauth2.RegisteredClient{}, digests: map[string][32]byte{}}
	registry.add("reports-worker", credential.Expose(), oauth2.ClientCredentialsGrantType)
	registry.clients["reports-worker"].AccessTokenFormat = format
	tokens, err := oauth2.NewMemoryTokenStore(clock, workerModels())
	if err != nil {
		panic(err)
	}
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		panic(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		panic(err)
	}

	server := httptest.NewUnstartedServer(nil)
	issuer := "https://" + server.Listener.Addr().String()
	generator, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{
		Issuer: issuer, Audience: "https://reports.example", Clients: registry,
		SigningKeys: keys, Clock: clock,
	})
	if err != nil {
		panic(err)
	}
	server.Config.Handler, err = oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: issuer, SigningKeys: keys, Scopes: []string{"reports.read"},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
		Services:          oauth2.ServerServices{Clients: registry, Tokens: tokens, Generator: generator, Clock: clock},
	})
	if err != nil {
		panic(err)
	}
	server.StartTLS()
	return server
}

func workerAPI(issuer *httptest.Server, clock oauth2.Clock) http.Handler {
	const origin = "https://reports.example"
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer.URL, Audience: origin, Algorithms: []string{"ES256"},
		Clock: clock, HTTPClient: issuer.Client(), Lookup: workerModels(),
	})
	if err != nil {
		panic(err)
	}
	required, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	handler, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
		Clock:    clock, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := oauth2.RequestToken(r.Context())
		if !ok || token.User != nil {
			panic("expected a verified machine token")
		}
		fmt.Fprint(w, token.Client.ClientID())
	}))
	if err != nil {
		panic(err)
	}
	return handler
}

func Example_workerJWT() {
	for _, format := range []string{"jwt", "opaque"} {
		clock := oauthtest.NewManualClock(time.Unix(1800000000, 0))
		credential := oauth2.MustSecret(rand.Text())
		issuer := workerIssuer(clock.Now, format, credential)
		defer issuer.Close()
		client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
			Issuer: issuer.URL, ClientID: "reports-worker", ClientSecret: credential,
			HTTPClient: issuer.Client(), Clock: clock.Now,
		})
		if err != nil {
			panic(err)
		}
		scope, err := oauth2.NewScope("reports.read")
		if err != nil {
			panic(err)
		}
		token, err := client.ClientCredentialsToken(context.Background(), scope)
		if err != nil {
			panic(err)
		}
		if token.TokenType != "Bearer" {
			panic("expected a bearer token")
		}

		api := workerAPI(issuer, clock.Now)
		call := func() {
			request := httptest.NewRequest(http.MethodGet, "https://reports.example/reports", nil)
			request.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
			result := httptest.NewRecorder()
			api.ServeHTTP(result, request)
			if result.Code == http.StatusOK {
				fmt.Println(format, result.Code, result.Body.String())
				return
			}
			fmt.Println(format, result.Code)
		}
		call()
		if format == "jwt" {
			if err := clock.Advance(2 * time.Hour); err != nil {
				panic(err)
			}
			call()
		}
	}
	// Output:
	// jwt 200 reports-worker
	// jwt 401
	// opaque 401
}
