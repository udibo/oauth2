package docs_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

// ExampleCheckPermissions asks a tenant whether the caller may write posts in
// another organization, which the caller's token does not answer.
func ExampleCheckPermissions() {
	ctx := context.Background()
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	udibo, err := tenant.New(ctx, tenant.Options{Issuer: "https://tenant-id.udibo.com", Clock: clock})
	if err != nil {
		panic(err)
	}
	must(udibo.AddUser(ctx, tenant.User{ID: "user-1", Username: "ada@example.com"}))
	must(udibo.AddClient(ctx, tenant.Client{ID: "app"}))
	must(udibo.AddOrganization(tenant.Organization{ID: "org-2", Slug: "writers"}))
	must(udibo.AddMember("org-2", "user-1", tenant.Membership{Permissions: []string{"posts:write"}}))
	accessToken, err := udibo.IssueAccessToken(ctx, tenant.TokenRequest{ClientID: "app", UserID: "user-1"})
	if err != nil {
		panic(err)
	}

	credential, err := oauth2.NewSecret(accessToken)
	if err != nil {
		panic(err)
	}
	answer, err := oauth2.CheckPermissions(ctx, oauth2.PermissionCheck{
		Endpoint:    "https://tenant-id.udibo.com/api/check",
		AccessToken: credential,
		Permissions: []string{"posts:write", "posts:delete"},
		Resource:    &oauth2.CheckResource{Type: "organization", ID: "org-2"},
		HTTPClient:  udibo.HTTPClient(),
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("write:", answer.Results["posts:write"])
	fmt.Println("delete:", answer.Results["posts:delete"])
	// Output:
	// write: true
	// delete: false
}

// newSignInApp mounts the backend-for-frontend for a Udibo tenant at /auth.
func newSignInApp() (http.Handler, error) {
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer:       os.Getenv("AUTH_ISSUER"),
		ClientID:     os.Getenv("AUTH_CLIENT_ID"),
		ClientSecret: oauth2.MustSecret(os.Getenv("AUTH_CLIENT_SECRET")),
		Clock:        time.Now,
	})
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.NewScope(strings.Fields(os.Getenv("AUTH_SCOPES"))...)
	if err != nil {
		return nil, err
	}
	keys, err := bff.NewCookieKeys([][]byte{[]byte(os.Getenv("AUTH_COOKIE_SECRET"))}, client.ClientID(), time.Now)
	if err != nil {
		return nil, err
	}
	browser, err := bff.New(bff.Options{
		Client: client, Origin: os.Getenv("APP_ORIGIN"), Clock: time.Now, Scope: scope,
		EncryptedCookies: &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(time.Now)},
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", browser)
	return mux, nil
}

// Example_signIn serves newSignInApp. It reads its settings from the
// environment, so it is compiled but not run.
func Example_signIn() {
	app, err := newSignInApp()
	must(err)
	must(http.ListenAndServe(":8080", app))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
