package docs_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func mixedTokenReader(issuer, audience string, httpClient *http.Client, api *oauth2.DirectClient, lookup oauth2.ModelLookup) (oauth2.TokenReader, error) {
	jwt, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: audience, Lookup: lookup, Algorithms: []string{"ES256"},
		HTTPClient: httpClient, Clock: time.Now,
	})
	if err != nil {
		return nil, err
	}
	remote := &oauth2.IntrospectionTokenReader{
		Issuer: issuer, Audience: audience, Client: api, Lookup: lookup,
	}
	return oauth2.NewCombinedTokenReader(oauth2.CombinedTokenReaderOptions{
		JWT: jwt, Introspection: remote,
	})
}

type observedTransport struct {
	http.RoundTripper
	calls atomic.Int32
}

func (t *observedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && r.URL.Path == string(oauth2.EndpointIntrospection) {
		t.calls.Add(1)
	}
	return t.RoundTripper.RoundTrip(r)
}

func Example_combinedReaders() {
	const issuer = "https://issuer.example"
	const reports = "https://reports.example"
	const billing = "https://billing.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	key, err := oauth2.GenerateSigningKey("ES256")
	must(err)
	keys, err := oauth2.NewSigningKeys(key)
	must(err)
	credential := rand.Text()
	worker := serviceClient("worker")
	server, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Issuer: issuer, Clock: time.Now, SigningKeys: keys,
		Clients: []oauthtest.ClientFixture{
			{Secret: rand.Text(), Registration: oauth2.RegisteredClient{
				Client: worker, GrantTypes: []oauth2.GrantType{oauth2.ClientCredentialsGrantType},
			}},
			{Secret: credential, Registration: oauth2.RegisteredClient{Client: serviceClient("reports-api")}},
		},
	})
	must(err)
	transport := &observedTransport{RoundTripper: server.HTTPClient.Transport}
	observed := *server.HTTPClient
	observed.Transport = transport
	clientSecret, err := oauth2.NewSecret(credential)
	must(err)
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "reports-api", ClientSecret: clientSecret,
		HTTPClient: &observed, Clock: time.Now,
	})
	must(err)
	reader, err := mixedTokenReader(issuer, reports, &observed, client, server.Directory.ModelLookup())
	must(err)
	required, err := oauth2.NewScope("reports.read")
	must(err)
	api, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: reports, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := oauth2.RequestToken(r.Context())
		if !ok || token.User != nil || token.Client.ClientID() != worker.ClientID() {
			panic("unexpected caller")
		}
		w.WriteHeader(http.StatusOK)
	}))
	must(err)
	signed, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{
		Issuer: issuer, SigningKeys: keys, Clock: time.Now,
	})
	must(err)
	check := func(generator oauth2.TokenGenerator, resource string) {
		expiry := time.Now().Add(time.Minute)
		request := oauth2.AccessTokenRequest{
			GrantSubject: oauth2.GrantSubject{Client: worker, Scope: required},
			Resource:     resource, ExpiresAt: &expiry,
		}
		raw, err := generator.GenerateAccessToken(ctx, request)
		must(err)
		access, err := oauth2.NewSecret(raw)
		must(err)
		must(server.Tokens.Save(ctx, oauth2.Token{AccessTokenRequest: request, AccessToken: access}))
		req := httptest.NewRequest(http.MethodGet, reports+"/reports", nil)
		req.Header.Set("Authorization", "Bearer "+access.Expose())
		result := httptest.NewRecorder()
		api.ServeHTTP(result, req)
		fmt.Println(result.Code, transport.calls.Load())
	}
	check(signed, reports)
	check(signed, billing)
	check(oauth2.OpaqueTokenGenerator{}, reports)
	check(oauth2.OpaqueTokenGenerator{}, billing)
	// Output:
	// 200 0
	// 401 0
	// 200 1
	// 401 2
}
