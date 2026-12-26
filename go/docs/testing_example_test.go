package docs_test

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

type person string

func (id person) UserID() string { return string(id) }

func ExampleNewServer_signIn() {
	ctx := context.Background()
	clock := oauthtest.NewManualClock(time.Unix(1800000000, 0))
	const callback = "https://app.example/auth/callback"
	issuer, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Clock: clock.Now, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000},
		Scopes: []string{"reports.read"},
		Users:  []oauthtest.UserFixture{{User: person("alex")}},
		Clients: []oauthtest.ClientFixture{{Secret: "app-secret", Registration: oauth2.RegisteredClient{
			Client:       serviceClient("app"),
			GrantTypes:   []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
			RedirectURIs: []string{callback},
		}}},
	})
	if err != nil {
		panic(err)
	}
	app, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: "https://issuer.example", ClientID: "app", ClientSecret: oauth2.MustSecret("app-secret"),
		Clock: clock.Now, HTTPClient: issuer.HTTPClient,
	})
	if err != nil {
		panic(err)
	}
	scope, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}

	// Authorize stands in for the browser: the fixture approves the first
	// seeded user and answers with the redirect to the callback.
	request, err := app.Authorize(ctx, callback, scope)
	if err != nil {
		panic(err)
	}
	approval, err := issuer.Authorize(ctx, request.URL, nil)
	if err != nil {
		panic(err)
	}
	approval.Body.Close()
	token, err := request.Callback(ctx, approval.Header.Get("Location"))
	if err != nil {
		panic(err)
	}
	record, err := issuer.Tokens.GetToken(ctx, token.AccessToken.Expose())
	if err != nil {
		panic(err)
	}
	fmt.Println(approval.StatusCode == http.StatusFound, record.User.UserID(), record.Scope)

	// Move the clock past the token's lifetime instead of sleeping.
	if err := clock.Advance(2 * time.Hour); err != nil {
		panic(err)
	}
	fmt.Println("expired:", oauth2.StoredExpired(clock.Now(), record.ExpiresAt, 0))
	// Output:
	// true alex reports.read
	// expired: true
}
