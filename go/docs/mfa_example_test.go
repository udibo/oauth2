package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

// newMFAService throttles guesses to five per user per five minutes. Use a
// rate-limit store every instance shares in production.
func newMFAService(store identity.EnrollmentStore) (*identity.MFAService, error) {
	return identity.NewMFAService(identity.MFAOptions{
		Store: store,
		Clock: time.Now,
		Limiter: &identity.DefaultRateLimiter{
			Store:  identity.NewMemoryRateLimitStore(),
			Clock:  time.Now,
			Limit:  5,
			Window: 5 * time.Minute,
		},
	})
}

// pendingSignIn is "passed the first factor, owes a code", sealed into a
// short-lived HttpOnly cookie scoped to the challenge path.
type pendingSignIn struct {
	UserID    string `json:"user_id"`
	ExpiresAt int64  `json:"expires_at"`
}

// beginChallenge runs after the first factor and answers the cookie value.
func beginChallenge(key *oauthcrypto.SealKey, userID string) (string, error) {
	return key.SealJSON(pendingSignIn{UserID: userID, ExpiresAt: time.Now().Add(5 * time.Minute).Unix()})
}

// finishChallenge is the challenge form's handler. It answers the user to
// start a session for, or "" when the cookie or the code is not good.
func finishChallenge(ctx context.Context, mfa *identity.MFAService, key *oauthcrypto.SealKey, cookie, code string) (string, error) {
	raw, err := key.OpenJSON(cookie)
	if err != nil {
		return "", nil
	}
	var pending pendingSignIn
	if json.Unmarshal(raw, &pending) != nil || pending.ExpiresAt < time.Now().Unix() {
		return "", nil
	}
	// Look the user up again here: an account disabled since the first
	// factor must not finish signing in.
	result, err := mfa.Verify(ctx, pending.UserID, code, identity.FactorTOTP)
	if err != nil || !result.Valid {
		return "", err
	}
	return pending.UserID, nil
}

// ExampleMFAService enrolls an authenticator app, confirms it, and passes the
// sign-in challenge. The same code cannot be used twice.
func ExampleMFAService() {
	ctx := context.Background()
	mfa, err := newMFAService(identity.NewMemoryMFAStore())
	if err != nil {
		panic(err)
	}

	// Request 1: the enrollment screen renders the URI as a QR code.
	enrollment, err := mfa.StartEnrollment(ctx, "user-1", "Example", "ada@example.com")
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.HasPrefix(enrollment.ProvisioningURI.Expose(), "otpauth://totp/Example:"))

	// The user's authenticator app computes this from the QR code.
	secret, err := identity.DecodeTOTPSecret(enrollment.Secret.Expose())
	if err != nil {
		panic(err)
	}
	code, err := identity.TOTP{}.Code(secret, time.Now())
	if err != nil {
		panic(err)
	}

	// Request 2: the user types the code. Show the recovery codes once.
	confirmation, err := mfa.ConfirmEnrollment(ctx, "user-1", code)
	if err != nil {
		panic(err)
	}
	fmt.Println(confirmation.Confirmed, len(confirmation.RecoveryCodes))

	// At the next sign-in, after the password, the challenge owes a code.
	key, err := oauthcrypto.DeriveSealKey([]byte("a 32-byte or longer secret, from config"), "pending sign-in")
	if err != nil {
		panic(err)
	}
	cookie, err := beginChallenge(key, "user-1")
	if err != nil {
		panic(err)
	}
	userID, err := finishChallenge(ctx, mfa, key, cookie, code)
	if err != nil {
		panic(err)
	}
	fmt.Printf("replayed code signs in: %t\n", userID != "")
	// Output:
	// true
	// true 10
	// replayed code signs in: false
}
