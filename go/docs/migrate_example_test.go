//go:build cgo

package docs_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"golang.org/x/crypto/bcrypt"
)

// ExampleService_importedPasswords signs in a user whose only password is a
// bcrypt hash imported from the old system, and upgrades it on the way.
func ExampleService_importedPasswords() {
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

	// The bulk import writes the old hash to the legacy column and no native credential.
	oldHash, err := bcrypt.GenerateFromPassword([]byte("hunter2 is not secure"), 10)
	if err != nil {
		panic(err)
	}
	if _, err := users.db.ExecContext(ctx, "INSERT INTO users(email, legacy) VALUES(?, ?)", "grace@example.com", string(oldHash)); err != nil {
		panic(err)
	}

	accountsService, err := identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users:           users,
		Clock:           time.Now,
		Imported:        users,
		LegacyVerifiers: []identity.LegacyPasswordVerifier{identity.BcryptVerifier, identity.PBKDF2Verifier{}},
		OnEvent: func(_ context.Context, event identity.IdentityEvent) {
			if event.Kind == "password.upgraded" {
				fmt.Println("upgraded from", event.VerifierID)
			}
		},
	})
	if err != nil {
		panic(err)
	}
	id, err := accountsService.SignIn(ctx, "grace@example.com", "hunter2 is not secure")
	if err != nil {
		panic(err)
	}
	legacy, err := users.GetLegacyCredential(ctx, id)
	if err != nil {
		panic(err)
	}
	native, err := users.GetCredential(ctx, id)
	if err != nil {
		panic(err)
	}
	fmt.Println("legacy cleared:", legacy == nil, "native:", native.Params.Algorithm)
	// Output:
	// upgraded from bcrypt
	// legacy cleared: true native: pbkdf2-sha256
}
