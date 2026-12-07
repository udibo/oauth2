package docs_test

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/udibo/oauth2/go"
)

type serviceClient string

func (id serviceClient) ClientID() string { return string(id) }

// clientRegistry keeps registrations and SHA-256 digests of client secrets.
// Production applications load these from their database.
type clientRegistry struct {
	clients map[string]*oauth2.RegisteredClient
	digests map[string][32]byte
}

func (r clientRegistry) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	return r.clients[id], nil
}

func (r clientRegistry) VerifyClientSecret(_ context.Context, client oauth2.Client, secret string) (bool, error) {
	want, ok := r.digests[client.ClientID()]
	got := sha256.Sum256([]byte(secret))
	return ok && subtle.ConstantTimeCompare(want[:], got[:]) == 1, nil
}

func (r clientRegistry) add(id, secret string, grants ...oauth2.GrantType) {
	r.clients[id] = &oauth2.RegisteredClient{Client: serviceClient(id), GrantTypes: grants}
	r.digests[id] = sha256.Sum256([]byte(secret))
}

// startIssuer hosts an authorization server that issues client-credentials
// tokens to "reports-worker" and lets "reports-api" introspect them.
func startIssuer(clock oauth2.Clock) (*httptest.Server, error) {
	registry := clientRegistry{clients: map[string]*oauth2.RegisteredClient{}, digests: map[string][32]byte{}}
	registry.add("reports-worker", "worker-secret", oauth2.ClientCredentialsGrantType)
	registry.add("reports-api", "api-secret")
	lookup := oauth2.ModelLookup{Client: func(ctx context.Context, id string) (oauth2.Client, error) {
		if r, _ := registry.LookupClient(ctx, id); r != nil {
			return r.Client, nil
		}
		return nil, nil
	}, User: func(context.Context, string) (oauth2.User, error) {
		return nil, nil // This issuer has no users; it serves machine clients only.
	}}
	tokens, err := oauth2.NewMemoryTokenStore(clock, lookup)
	if err != nil {
		return nil, err
	}
	server := httptest.NewUnstartedServer(nil)
	issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer:            "https://" + server.Listener.Addr().String(),
		Scopes:            []string{"reports.read"},
		Services:          oauth2.ServerServices{Clients: registry, Tokens: tokens, Clock: clock},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
	if err != nil {
		return nil, err
	}
	server.Config.Handler = issuer
	server.StartTLS()
	return server, nil
}

func ExampleNewAuthorizationServer() {
	server, err := startIssuer(time.Now)
	if err != nil {
		panic(err)
	}
	defer server.Close()

	worker, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-worker", ClientSecret: oauth2.MustSecret("worker-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	scope, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	token, err := worker.ClientCredentialsToken(context.Background(), scope)
	if err != nil {
		panic(err)
	}
	fmt.Println(token.TokenType, token.Scope)
	// Output: Bearer reports.read
}

func ExampleIntrospectionTokenReader() {
	server, err := startIssuer(time.Now)
	if err != nil {
		panic(err)
	}
	defer server.Close()

	// The API authenticates to the issuer as its own confidential client.
	api, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-api", ClientSecret: oauth2.MustSecret("api-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	reader := &oauth2.IntrospectionTokenReader{Client: api, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return serviceClient(id), nil },
	}}
	required, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	reports, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: "https://api.example", Tokens: reader},
		Clock:    time.Now,
		Scope:    oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		fmt.Fprintf(w, "reports for %s", token.Client.ClientID())
	}))
	if err != nil {
		panic(err)
	}

	call := func(authorization string) {
		req := httptest.NewRequest(http.MethodGet, "https://api.example/reports", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		rec := httptest.NewRecorder()
		reports.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate"))
			return
		}
		body, _ := io.ReadAll(rec.Body)
		fmt.Println(rec.Code, string(body))
	}
	call("")
	call("Bearer not-a-token")

	worker, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: server.URL, ClientID: "reports-worker", ClientSecret: oauth2.MustSecret("worker-secret"),
		HTTPClient: server.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	token, err := worker.ClientCredentialsToken(context.Background(), required)
	if err != nil {
		panic(err)
	}
	call("Bearer " + token.AccessToken.Expose())
	// Output:
	// 401 Bearer realm="Service"
	// 401 Bearer realm="Service", error="invalid_token", error_description="Authentication is required to access this resource."
	// 200 reports for reports-worker
}
