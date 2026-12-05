package contracttest

import (
	"testing"

	"github.com/udibo/oauth2/go"
)

// Users checks ID lookup and password authentication against a registered
// application user. unknown must be unregistered as both an ID and a username.
func Users(t *testing.T, service oauth2.UserService, user oauth2.User, username, password, unknown string, usernameOf func(oauth2.User) string) {
	t.Helper()
	for _, tc := range []struct {
		name, id string
		want     oauth2.User
	}{
		{"returns-undefined-unknown-id", unknown, nil},
		{"returns-user-known-id", user.UserID(), user},
	} {
		t.Run("[contract:user-service/get/"+tc.name+"]", func(t *testing.T) {
			got, err := service.LookupUser(t.Context(), tc.id)
			if err != nil || (got == nil) != (tc.want == nil) || got != nil && (got.UserID() != tc.want.UserID() || usernameOf(got) != username) {
				t.Errorf("unexpected user for ID %q, error %v", tc.id, err)
			}
		})
	}
	for _, tc := range []struct {
		name, username, password string
		want                     oauth2.User
	}{
		{"returns-undefined-unknown-username", unknown, password, nil},
		{"returns-undefined-wrong-password", username, password + "-wrong", nil},
		{"returns-user-username-password-match", username, password, user},
	} {
		t.Run("[contract:user-service/getauthenticated/"+tc.name+"]", func(t *testing.T) {
			got, err := service.AuthenticateUser(t.Context(), tc.username, tc.password)
			if err != nil || (got == nil) != (tc.want == nil) || got != nil && got.UserID() != tc.want.UserID() {
				t.Errorf("unexpected authentication result for %q, error %v", tc.username, err)
			}
		})
	}
}
