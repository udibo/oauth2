package identity

import (
	"context"
	"errors"
)

// ErrPasswordNotChecked means the verifier did not check the password and
// never sent it outside the process. A remote timeout counts as a failure.
var ErrPasswordNotChecked = errors.New("password not checked")

// LegacyPasswordVerifier identifies one imported hash format. ID identifies
// the format for migration records. CanVerify only inspects the stored hash.
type LegacyPasswordVerifier interface {
	ID() string
	CanVerify(encoded string) bool
	Verify(ctx context.Context, password, encoded string) (bool, error)
}

// FindLegacyVerifier selects the first recognizer for this stored credential.
func FindLegacyVerifier(verifiers []LegacyPasswordVerifier, encoded string) LegacyPasswordVerifier {
	for _, v := range verifiers {
		if recognizes(v, encoded) {
			return v
		}
	}
	return nil
}

// Isolate application recognizers, just as a throwing recognizer is skipped
// by the reference implementation.
func recognizes(v LegacyPasswordVerifier, encoded string) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return v != nil && v.CanVerify(encoded)
}

// VerifyLegacyPassword tries only the selected verifier. A mismatch, an
// unknown format or a verifier failure returns false. It preserves request
// cancellation and the explicit signal that a password was never checked.
func VerifyLegacyPassword(ctx context.Context, verifiers []LegacyPasswordVerifier, password, encoded string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return verifySelectedLegacy(ctx, FindLegacyVerifier(verifiers, encoded), password, encoded)
}

func verifySelectedLegacy(ctx context.Context, v LegacyPasswordVerifier, password, encoded string) (bool, error) {
	if v == nil {
		return false, nil
	}
	match, err := checkLegacyPassword(ctx, v, password, encoded)
	if canceled := ctx.Err(); canceled != nil {
		return false, canceled
	}
	if errors.Is(err, ErrPasswordNotChecked) {
		return false, ErrPasswordNotChecked
	}
	return err == nil && match, nil
}

func checkLegacyPassword(ctx context.Context, v LegacyPasswordVerifier, password, encoded string) (match bool, err error) {
	defer func() {
		if recover() != nil {
			match = false
		}
	}()
	return v.Verify(ctx, password, encoded)
}
