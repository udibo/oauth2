package docs_test

import (
	"context"
	"fmt"
	"time"

	"github.com/udibo/oauth2/go"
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

	answer, err := oauth2.CheckPermissions(ctx, oauth2.PermissionCheck{
		Endpoint:    "https://tenant-id.udibo.com/api/check",
		AccessToken: accessToken,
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

func must(err error) {
	if err != nil {
		panic(err)
	}
}
