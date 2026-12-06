package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// ErrPasswordFormat means the imported format has no verifier in this package.
var ErrPasswordFormat = errors.New("unsupported imported password hash")

// VerifyImportedPassword checks a PBKDF2, bcrypt or scrypt credential during migration.
// On success, applications can replace it with a fresh PasswordHasher credential.
// It refuses bcrypt costs above 14 and bounds scrypt to 64 MiB of ROMix memory
// and 2^20 block operations per verification.
func VerifyImportedPassword(ctx context.Context, password, encoded string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(encoded) > 4096 {
		return false, nil
	}
	var match bool
	switch {
	case strings.HasPrefix(encoded, "$2a$"), strings.HasPrefix(encoded, "$2b$"), strings.HasPrefix(encoded, "$2y$"):
		cost, err := bcrypt.Cost([]byte(encoded))
		if err != nil || len(encoded) != 60 || cost > 14 {
			return false, nil
		}
		// bcrypt counts UTF-8 bytes, including when the boundary splits a rune.
		match = bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password[:min(72, len(password))])) == nil
	case strings.HasPrefix(encoded, "pbkdf2_"), strings.HasPrefix(encoded, "$pbkdf2-"):
		return (PBKDF2Verifier{}).Verify(ctx, password, encoded)
	case strings.HasPrefix(encoded, "$scrypt$"):
		match = verifyScrypt(password, encoded)
	default:
		return false, ErrPasswordFormat
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return match, nil
}

func verifyScrypt(password, encoded string) bool {
	h, err := ParsePHC(encoded)
	if err != nil || h.Version != nil || len(h.Params) != 3 ||
		len(h.Salt) < 1 || len(h.Salt) > 256 || len(h.Hash) < 16 || len(h.Hash) > 128 {
		return false
	}
	ln, errN := strconv.ParseUint(h.Params["ln"], 10, 5)
	r, errR := strconv.ParseUint(h.Params["r"], 10, 16)
	p, errP := strconv.ParseUint(h.Params["p"], 10, 16)
	if errN != nil || errR != nil || errP != nil || ln < 1 || ln > 19 || r == 0 || p == 0 {
		return false
	}
	n := uint64(1) << ln
	// Check work and allocation bounds before converting to platform ints.
	if n*r > 1<<19 || n*r*p > 1<<20 || r*p > 1<<16 {
		return false
	}
	got, err := scrypt.Key([]byte(password), h.Salt, int(n), int(r), int(p), len(h.Hash))
	return err == nil && subtle.ConstantTimeCompare(got, h.Hash) == 1
}
