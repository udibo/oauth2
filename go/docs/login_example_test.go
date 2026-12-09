//go:build cgo

package docs_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

// newIdentityService builds the password flows over the accounts table. The
// mail hook stands in for your email provider and keeps the last message.
func newIdentityService(users accounts, outbox *identity.DeliveryMessage) (*identity.Service[signUpForm, account], error) {
	return identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users:    users,
		Clock:    time.Now,
		Imported: users,
		Mail: &identity.MailOptions{
			BaseURL: "https://auth.example.com",
			Tokens:  identity.TokenFlow{Store: identity.NewMemoryTokenFlowStore(), Clock: time.Now},
			Deliver: func(_ context.Context, message identity.DeliveryMessage) error {
				*outbox = message
				return nil
			},
		},
	})
}

// ExampleService signs a user up, signs them in, and resets their password
// through the emailed link.
func ExampleService() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "accounts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	users, err := openAccounts(filepath.Join(dir, "users.db"))
	if err != nil {
		panic(err)
	}
	defer users.db.Close()
	var outbox identity.DeliveryMessage
	accountsService, err := newIdentityService(users, &outbox)
	if err != nil {
		panic(err)
	}

	id, err := accountsService.SignUp(ctx, "correct horse battery staple", signUpForm{Email: "ada@example.com"})
	if err != nil {
		panic(err)
	}
	signedIn, err := accountsService.SignIn(ctx, "ada@example.com", "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	fmt.Println("signed in:", signedIn == id)

	// A wrong password answers an empty ID after the refusal floor.
	refused, err := accountsService.SignIn(ctx, "ada@example.com", "wrong password")
	if err != nil {
		panic(err)
	}
	fmt.Println("refused:", refused == "")

	// The reset link carries a single-use token, stored only as a hash.
	if err := accountsService.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		panic(err)
	}
	fmt.Println("mailed:", outbox.To, outbox.Purpose)
	reset, err := accountsService.ResetPassword(ctx, outbox.Token.Expose(), "a brand new passphrase")
	if err != nil {
		panic(err)
	}
	again, err := accountsService.ResetPassword(ctx, outbox.Token.Expose(), "yet another passphrase")
	if err != nil {
		panic(err)
	}
	fmt.Println("reset:", reset != "", "reused:", again != "")
	// Output:
	// signed in: true
	// refused: true
	// mailed: ada@example.com password-reset
	// reset: true reused: false
}
