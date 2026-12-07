package contracttest

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/udibo/oauth2/go"
)

// ClientAuthentication runs the registration lookup and credential checks.
// Supply a registry containing the two clients, along with an unregistered ID.
func ClientAuthentication(t *testing.T, registry oauth2.ServerClients, publicID, confidentialID, secret, unknownID string) {
	t.Helper()
	for _, tc := range []struct {
		id, client string
		exists     bool
	}{
		{"get/returns-undefined-unknown-id", unknownID, false},
		{"get/returns-registered-client", confidentialID, true},
	} {
		t.Run("[contract:client-service/"+tc.id+"]", func(t *testing.T) {
			got, err := registry.LookupClient(t.Context(), tc.client)
			if err != nil || (got != nil) != tc.exists || got != nil && (got.Client == nil || got.Client.ClientID() != tc.client) {
				t.Fatalf("lookup %q returned %v, error %v", tc.client, got, err)
			}
		})
	}
	for _, tc := range []struct {
		id, client string
		secret     *string
		accept     bool
	}{
		{"returns-public-client-without-secret", publicID, nil, true},
		{"returns-undefined-public-client-presents", publicID, new("unissued"), false},
		{"returns-public-client-presented-secret", publicID, new(""), true},
		{"returns-undefined-confidential-client-no", confidentialID, nil, false},
		{"returns-undefined-confidential-client-wrong", confidentialID, new(secret + "-wrong"), false},
		{"returns-confidential-client-matching-secret", confidentialID, &secret, true},
		{"returns-undefined-placeholder-secret", confidentialID, new(oauth2.SecretPlaceholder), false},
	} {
		t.Run("[contract:client-service/getauthenticated/"+tc.id+"]", func(t *testing.T) {
			check := func(header http.Header, form url.Values, method oauth2.ClientAuthMethod) {
				t.Helper()
				got, err := oauth2.AuthenticateClient(t.Context(), registry, header, form)
				if !tc.accept {
					var e *oauth2.Error
					if got != nil || !errors.As(err, &e) || e.Code() != "invalid_client" {
						t.Fatalf("client credentials unexpectedly accepted or returned wrong error: %v", err)
					}
					return
				}
				if tc.client == publicID {
					method = oauth2.AuthNone
				}
				if err != nil || got == nil || got.Registration == nil || got.Registration.Client == nil || got.Registration.Client.ClientID() != tc.client || got.Method != method {
					t.Fatalf("expected client %q authenticated with %q, error %v", tc.client, method, err)
				}
			}
			form := url.Values{"client_id": {tc.client}}
			if tc.secret == nil {
				check(nil, form, oauth2.AuthNone)
				return
			}
			form.Set("client_secret", *tc.secret)
			check(nil, form, oauth2.AuthClientSecretPost)
			check(http.Header{"Authorization": {oauth2.BasicAuth(tc.client, *tc.secret)}}, nil, oauth2.AuthClientSecretBasic)
		})
	}
}

// ClientOwners checks the owners returned with an owned and an unowned client.
func ClientOwners(t *testing.T, registry oauth2.ServerClients, ownedID, unownedID string, owner oauth2.User) {
	t.Helper()
	for _, tc := range []struct {
		name, client string
		owner        oauth2.User
	}{
		{"resolves-nothing-client-registered-without", unownedID, nil},
		{"returns-associated-user-was-registered", ownedID, owner},
	} {
		t.Run("[contract:client-service/getuser/"+tc.name+"]", func(t *testing.T) {
			reg, err := registry.LookupClient(t.Context(), tc.client)
			if err != nil || reg == nil || (reg.Owner == nil) != (tc.owner == nil) || tc.owner != nil && reg.Owner.UserID() != tc.owner.UserID() {
				t.Errorf("unexpected owner for client %q, error %v", tc.client, err)
			}
		})
	}
}
