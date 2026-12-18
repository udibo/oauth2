package docs_test

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func Example_serverPKCE() {
	const issuer = "https://issuer.example"
	const callback = "https://app.example/callback"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{callback}}))
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.SignInAs("42", tenant.SignIn{}))
	transport := provider.HTTPClient()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "web", Clock: time.Now, HTTPClient: transport,
	})
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	login, err := client.Authorize(ctx, callback, scope)
	must(err)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, login.URL, nil)
	must(err)
	query := request.URL.Query()
	if query.Get("code_challenge_method") != "S256" ||
		len(query.Get("code_challenge")) != 43 || query.Has("code_verifier") {
		panic("unexpected authorization URL")
	}
	response, err := transport.Do(request)
	must(err)
	defer response.Body.Close()
	token, err := login.Callback(ctx, response.Header.Get("Location"))
	must(err)
	if token.IDToken.IsEmpty() {
		panic("missing ID token")
	}
	fmt.Println("S256 exchange complete")
	// Output: S256 exchange complete
}

func Example_storedPKCE() {
	const issuer = "https://issuer.example"
	const callback = "https://app.example/callback"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{callback}}))
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.SignInAs("42", tenant.SignIn{}))
	transport := provider.HTTPClient()
	options := oauth2.DirectClientOptions{
		Issuer: issuer, ClientID: "web", Clock: time.Now, HTTPClient: transport,
	}
	first, err := oauth2.NewDirectClient(options)
	must(err)
	second, err := oauth2.NewDirectClient(options)
	must(err)
	pending, err := oauth2.NewMemoryAuthRequestStorage(time.Now, 10)
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	binding := oauth2.NewVerifier()
	login, err := first.AuthorizeStoredWithOptions(ctx, pending, binding, callback,
		oauth2.StoredAuthorizationOptions{Scope: scope, ReturnTo: "/reports"})
	must(err)

	response, err := transport.Get(login)
	must(err)
	defer response.Body.Close()
	location := response.Header.Get("Location")
	exchange, err := second.CallbackStoredResult(ctx, pending, binding, callback, location)
	must(err)
	if exchange.ReturnTo != "/reports" || exchange.Token.IDToken.IsEmpty() {
		panic("incomplete sign-in")
	}
	fmt.Println("Resumed", exchange.ReturnTo)
	// Output: Resumed /reports
}
