package contracttest

import (
	"github.com/udibo/oauth2/go"
	"testing"
)

// TokenReader checks the shared contract against an issued user token with
// expiry and scope. bad is a different credential the reader must reject.
func TokenReader(t *testing.T, r oauth2.TokenReader, want oauth2.Token, bad string) {
	t.Helper()
	if want.User == nil || want.Client == nil || want.ExpiresAt == nil || want.Scope.Len() == 0 || want.AccessToken.Expose() == "" || bad == want.AccessToken.Expose() {
		t.Fatal("invalid reader contract fixture")
	}
	get := func(t *testing.T) *oauth2.Token {
		t.Helper()
		got, err := r.GetToken(t.Context(), want.AccessToken.Expose())
		if err != nil || got == nil {
			t.Fatalf("reader rejected fixture: %v", err)
		}
		return got
	}
	t.Run("[contract:token-reader/echoes-back-access-token-was]", func(t *testing.T) {
		if !get(t).AccessToken.Equal(want.AccessToken) {
			t.Fatal("credential differs")
		}
	})
	t.Run("[contract:token-reader/projects-client-token-was-issued]", func(t *testing.T) {
		client := get(t).Client
		if client == nil || client.ClientID() != want.Client.ClientID() {
			t.Fatal("incorrect client")
		}
	})
	t.Run("[contract:token-reader/projects-user-token-was-issued]", func(t *testing.T) {
		user := get(t).User
		if user == nil || user.UserID() != want.User.UserID() {
			t.Fatal("incorrect resource owner")
		}
	})
	t.Run("[contract:token-reader/exposes-granted-scope]", func(t *testing.T) {
		if !get(t).Scope.Equal(want.Scope) {
			t.Fatal("incorrect granted scope")
		}
	})
	t.Run("[contract:token-reader/exposes-expiry-date-token-carries]", func(t *testing.T) {
		exp := get(t).ExpiresAt
		if exp == nil || !exp.Equal(*want.ExpiresAt) {
			t.Fatal("incorrect expiry")
		}
	})
	t.Run("[contract:token-reader/resolves-undefined-tokens-cannot-validate]", func(t *testing.T) {
		got, err := r.GetToken(t.Context(), bad)
		if got != nil || err != nil {
			t.Fatal("refusal expected", err)
		}
	})
}
