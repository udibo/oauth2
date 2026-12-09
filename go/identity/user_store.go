package identity

import (
	"context"

	"github.com/udibo/oauth2/go"
)

// UserStore persists application-defined profiles, users and password hashes.
// Lookups return found=false for an unknown key. EmailOf returns the current
// stored address, or the empty string when the user has no address.
// FindByIdentifier must reach at most one account for an identifier: when one
// account's login may equal another's email, refuse that in Create with
// identifier_taken, or the winner is whichever row the query returns first.
// The service never calls it with an empty identifier.
type UserStore[P any, U oauth2.User] interface {
	Create(context.Context, P, PasswordCredential) (U, error)
	FindByIdentifier(context.Context, string) (U, bool, error)
	FindByEmail(context.Context, string) (U, bool, error)
	EmailOf(context.Context, U) (string, error)
	GetCredential(context.Context, string) (*PasswordCredential, error)
	SetCredential(context.Context, string, PasswordCredential) error
	// ReplaceCredential compares the complete native credential by value.
	// nil expects an absent native credential. A supplied imported hash must
	// also match in the same atomic write. Reads after a loss see committed state.
	ReplaceCredential(ctx context.Context, id string, expected *PasswordCredential, next PasswordCredential, imported *string) (bool, error)
	// ResetCredential sets the credential, clears the imported hash and revokes
	// all sessions for this user in one transaction. It returns the number revoked.
	ResetCredential(context.Context, string, PasswordCredential) (int, error)
	// A supplied issuedFor address must still match the user's current email.
	MarkEmailVerified(ctx context.Context, id string, issuedFor *string) error
}

// ImportedCredentials is the additional storage used for migration on sign-in.
type ImportedCredentials interface {
	GetLegacyCredential(context.Context, string) (*string, error)
	ClearLegacyCredential(context.Context, string) error
}
