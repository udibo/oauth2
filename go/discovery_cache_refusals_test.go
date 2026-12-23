package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type fixedDiscovery struct{ doc string }

func (f fixedDiscovery) Resolve(context.Context, string, oauth2.DiscoveryLoader) (oauth2.DiscoveryEntry, error) {
	return oauth2.DiscoveryEntry{Metadata: json.RawMessage(f.doc), NeverExpires: true}, nil
}

func TestDirectClientRevalidatesSharedDiscoveryEntries(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	for name, doc := range map[string]string{
		"other issuer":        `{"issuer":"https://other.example","authorization_endpoint":"https://other.example/authorize","token_endpoint":"https://other.example/token"}`,
		"plain HTTP endpoint": `{"issuer":"https://issuer.example","authorization_endpoint":"http://issuer.example/authorize","token_endpoint":"https://issuer.example/token"}`,
		"non-string endpoint": `{"issuer":"https://issuer.example","authorization_endpoint":7,"token_endpoint":"https://issuer.example/token"}`,
		"not an object":       `[]`,
	} {
		c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, DiscoveryCache: fixedDiscovery{doc}})
		if err != nil {
			t.Fatal(err)
		}
		if doc, err := c.Discover(t.Context()); err == nil {
			t.Error(name, doc)
		}
	}
}

func TestDirectClientRefusesUnusableSetups(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, DisallowPrivateNetwork: true, HTTPClient: &http.Client{Transport: http.DefaultTransport}}); err == nil {
		t.Error("private network restriction with a custom transport")
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{ClientID: "app", Clock: clock, TokenEndpoint: "https://issuer.example/token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Discover(t.Context()); err == nil {
		t.Error("discovery without an issuer")
	}
	if _, err := c.ClientCredentialsToken(t.Context(), oauth2.Scope{}); err == nil {
		t.Error("client credentials without a secret")
	}
}
