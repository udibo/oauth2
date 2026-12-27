package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/identity/external"
	"github.com/udibo/oauth2/go/oauthcrypto"
	"github.com/udibo/oauth2/go/oauthtest"
)

// ExampleFlow signs a user in with an OpenID Connect provider. The start
// route seals the attempt's transient into a cookie value, and the callback
// opens it again.
func ExampleFlow() {
	ctx := context.Background()
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	const callback = "https://app.example/auth/corp/callback"
	provider := corpIdentityProvider(ctx, clock, callback)

	corp, err := external.NewOIDCProvider(external.OIDCOptions{
		ID: "corp", DisplayName: "Example Corp", Issuer: "https://issuer.example",
		ClientID: "app", ClientSecret: oauth2.MustSecret("app-secret"),
		Clock: clock, Transport: provider.HTTPClient.Transport,
	})
	if err != nil {
		panic(err)
	}
	cookieKey, err := oauthcrypto.DeriveSealKey([]byte("a 32-byte secret from your secret manager"), "external-sign-in")
	if err != nil {
		panic(err)
	}
	flow, err := external.NewFlow(external.Options{Provider: corp, Clock: clock})
	if err != nil {
		panic(err)
	}

	// GET /auth/corp: set the cookie (HttpOnly, Secure, SameSite=Lax, scoped
	// to the callback, Max-Age 600) and redirect to started.URL.
	started, err := flow.Start(ctx, external.StartOptions{RedirectURI: callback})
	if err != nil {
		panic(err)
	}
	cookie, err := cookieKey.SealJSON(started.Transient.Stored())
	if err != nil {
		panic(err)
	}

	// The provider signs the user in and redirects back to the callback.
	approval, err := provider.Authorize(ctx, started.URL, nil)
	if err != nil {
		panic(err)
	}
	approval.Body.Close()
	back, err := url.Parse(approval.Header.Get("Location"))
	if err != nil {
		panic(err)
	}

	// GET /auth/corp/callback: clear the cookie first, then open it and finish.
	opened, err := cookieKey.OpenJSON(cookie)
	if err != nil {
		panic(err)
	}
	var stored external.StoredTransient
	if err := json.Unmarshal(opened, &stored); err != nil {
		panic(err)
	}
	transient, err := stored.Restore()
	if err != nil {
		panic(err)
	}
	profile, err := flow.Finish(ctx, back.Query(), transient)
	if err != nil {
		panic(err)
	}
	fmt.Println(profile.Provider, profile.Subject)
	// Output: corp alex
}

// corpIdentityProvider stands in for the company's OpenID provider.
func corpIdentityProvider(ctx context.Context, clock oauth2.Clock, callback string) *oauthtest.Server {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		panic(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		panic(err)
	}
	server, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Clock: clock, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000}, SigningKeys: keys,
		Scopes: []string{"openid", "email", "profile"},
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
	return server
}
