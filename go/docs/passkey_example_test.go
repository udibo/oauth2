package docs_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity/passkey"
	"github.com/udibo/oauth2/go/oauthtest"
)

// newPasskeys is the relying party for https://auth.example.com. Production
// keeps credentials and ceremonies in your database.
func newPasskeys(store *passkey.MemoryStore) (*passkey.Service, error) {
	return passkey.New(passkey.Options{
		RPID:             "example.com",
		Name:             "Example",
		Origins:          []string{"https://auth.example.com"},
		UserVerification: passkey.VerificationRequired,
		Store:            store,
		Challenges:       store,
		Clock:            time.Now,
	})
}

// passkeyRoutes mounts the four ceremony routes under /passkeys/. Session
// reads your session. Registration needs a signed-in user, and the handler
// answers 401 without one; authentication needs only a binding to this
// browser.
func passkeyRoutes(passkeys *passkey.Service, session func(*http.Request) (binding, userID string), signIn func(http.ResponseWriter, *http.Request, string)) (http.Handler, error) {
	routes, err := passkeys.Handler(passkey.HandlerOptions{
		Session: func(_ context.Context, r *http.Request, _ bool) (passkey.BrowserSession, error) {
			binding, userID := session(r)
			return passkey.BrowserSession{Binding: binding, User: passkey.User{ID: userID, Name: userID}}, nil
		},
		Authenticated: func(w http.ResponseWriter, r *http.Request, v passkey.Verification) {
			signIn(w, r, v.UserID)
		},
	})
	if err != nil {
		return nil, err
	}
	return http.StripPrefix("/passkeys", routes), nil
}

// ExampleService_BeginRegistration registers a passkey for a signed-in user,
// then signs in with it from the account picker.
func ExampleService_BeginRegistration() {
	ctx := context.Background()
	store, err := passkey.NewMemoryStore(time.Now)
	if err != nil {
		panic(err)
	}
	passkeys, err := newPasskeys(store)
	if err != nil {
		panic(err)
	}
	// Stands in for the browser and its authenticator.
	device, err := oauthtest.NewPasskeyAuthenticator(oauthtest.PasskeyAuthenticatorOptions{Origin: "https://auth.example.com"})
	if err != nil {
		panic(err)
	}

	ceremony, err := passkeys.BeginRegistration(ctx, "browser-1", passkey.User{ID: "user-1", Name: "ada@example.com"})
	if err != nil {
		panic(err)
	}
	reply, err := device.Register(ctx, ceremony)
	if err != nil {
		panic(err)
	}
	added, err := passkeys.FinishRegistration(ctx, ceremony.ID, "browser-1", "user-1", "Laptop", reply)
	if err != nil {
		panic(err)
	}

	// Later: an empty user lets the browser offer every passkey it holds.
	ceremony, err = passkeys.BeginAuthentication(ctx, "browser-2", "")
	if err != nil {
		panic(err)
	}
	assertion, err := device.Authenticate(ctx, ceremony, added.CredentialID)
	if err != nil {
		panic(err)
	}
	signedIn, err := passkeys.FinishAuthentication(ctx, ceremony.ID, "browser-2", "", assertion)
	if err != nil {
		panic(err)
	}
	fmt.Println(signedIn.UserID, signedIn.UserVerified)
	// Output: user-1 true
}

func TestPasskeyRoutesRefuseRegistrationWithoutASignedInUser(t *testing.T) {
	store, err := passkey.NewMemoryStore(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	passkeys, err := newPasskeys(store)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := passkeyRoutes(passkeys, func(*http.Request) (string, string) { return "browser-1", "" }, func(http.ResponseWriter, *http.Request, string) {
		t.Fatal("signed in without a ceremony")
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/passkeys/register/start", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://auth.example.com")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	routes.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("registration without a user answered %d, want 401", w.Code)
	}
}
