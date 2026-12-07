package contracttest

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// DPoPTokenStorage checks that persistence preserves sender constraints on
// access tokens, refresh credentials, and tombstones.
func DPoPTokenStorage(t *testing.T, fresh func(*testing.T) (oauth2.TokenStore, oauth2.GrantSubject, oauth2.Clock)) {
	t.Helper()
	for _, tc := range []struct {
		id           string
		confirmation *oauth2.Confirmation
	}{
		{"keeps-bound-tokens-confirmation-through", &oauth2.Confirmation{Thumbprint: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}},
		{"reads-token-saved-without-confirmation", nil},
	} {
		t.Run("[contract:dpop-token-storage/"+tc.id+"]", func(t *testing.T) {
			store, sub, now := fresh(t)
			ctx := t.Context()
			expiry := now().Add(time.Hour)
			v := oauth2.Token{
				AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &expiry, Confirmation: tc.confirmation},
				AccessToken:        oauth2.MustSecret("access"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh"), ExpiresAt: &expiry},
			}
			if err := store.Save(ctx, v); err != nil {
				t.Fatal(err)
			}
			check := func(got *oauth2.Token, err error) {
				t.Helper()
				if err != nil || got == nil {
					t.Fatalf("lookup did not return token: %v", err)
				}
				if (got.Confirmation == nil) != (tc.confirmation == nil) || tc.confirmation != nil && got.Confirmation.Thumbprint != tc.confirmation.Thumbprint {
					t.Fatal("persisted confirmation differs from the issued binding")
				}
			}
			check(store.GetToken(ctx, v.AccessToken.Expose()))
			check(store.GetRefreshToken(ctx, v.Refresh.Value.Expose()))
			if ok, err := store.Revoke(ctx, v.Refresh.Value.Expose(), oauth2.RefreshTokenHint); err != nil || !ok {
				t.Fatalf("revoke = %v, %v", ok, err)
			}
			check(store.GetRevokedRefreshToken(ctx, v.Refresh.Value.Expose()))
		})
	}
}
