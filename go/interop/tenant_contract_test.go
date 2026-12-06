//go:build interop

package interop_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestTypeScriptTenantContract(t *testing.T) {
	const issuer = "https://tenant.example"
	fixture, err := tenant.New(t.Context(), tenant.Options{Issuer: issuer, Clock: func() time.Time { return time.Unix(1770000000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.AddClient(t.Context(), tenant.Client{ID: "contract-app", Secret: "contract-secret", RedirectURIs: []string{"https://app.example/callback"}}); err != nil {
		t.Fatal(err)
	}
	contracttest.Tenant(t, fixture, contracttest.TenantOptions{Issuer: issuer, ClientID: "contract-app", ClientSecret: "contract-secret", RedirectURI: "https://app.example/callback", ReferenceDirectory: "../../typescript"})
}
