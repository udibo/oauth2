package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"

	"github.com/udibo/oauth2/go"
)

type Post struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
}

// region check-permissions

func checkPost(ctx context.Context, client *http.Client, accessToken oauth2.Secret, post Post) ([]string, error) {
	answer, err := oauth2.CheckPermissions(ctx, oauth2.PermissionCheck{
		Endpoint:    "https://northwind.example/api/check",
		AccessToken: accessToken,
		Permissions: []string{"posts:write", "posts:delete"},
		Resource:    &oauth2.CheckResource{Type: "organization", ID: post.OrganizationID},
		HTTPClient:  client,
	})
	if err != nil {
		var e *oauth2.Error
		if errors.As(err, &e) && e.Code() == "temporarily_unavailable" {
			return []string{post.ID + " check: temporarily unavailable"}, nil
		}
		return nil, err
	}

	decision := func(allowed bool) string {
		if allowed {
			return "allowed"
		}
		return "denied"
	}
	return []string{
		post.ID + " write: " + decision(answer.Results["posts:write"]),
		post.ID + " delete: " + decision(answer.Results["posts:delete"]),
	}, nil
}

// endregion

func main() {
	data, err := loadFixture()
	if err != nil {
		log.Fatal(err)
	}
	accessToken, err := oauth2.NewSecret(data.AccessToken)
	if err != nil {
		log.Fatal(err)
	}
	for _, scenario := range data.Cases {
		transport := &fixtureTransport{fixture: data, scenario: scenario}
		client := &http.Client{Transport: transport}
		lines, err := checkPost(context.Background(), client, accessToken, data.Post)
		if err != nil {
			log.Fatal(err)
		}
		if transport.calls != 1 || !slices.Equal(lines, scenario.Expected) {
			log.Fatalf("HTTP %d: got %d requests and %q, want one request and %q",
				scenario.Status, transport.calls, lines, scenario.Expected)
		}
		for _, line := range lines {
			fmt.Println(line)
		}
	}
}
