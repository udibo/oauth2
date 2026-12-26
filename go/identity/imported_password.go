package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"

	"github.com/sergeymakinen/go-crypt/argon2/argon2crypto"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// ErrPasswordFormat means the imported format has no verifier in this package.
var ErrPasswordFormat = errors.New("unsupported imported password hash")

// VerifyImportedPassword checks PBKDF2, bcrypt, Argon2 or scrypt during migration.
// On success, applications can replace it with a fresh PBKDF2PasswordHasher credential.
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
	case BcryptVerifier.CanVerify(encoded):
		cost, err := bcrypt.Cost([]byte(encoded))
		if err != nil || len(encoded) != 60 || cost > 14 {
			return false, nil
		}
		// bcrypt counts UTF-8 bytes, including when the boundary splits a rune.
		match = bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password[:min(72, len(password))])) == nil
	case strings.HasPrefix(encoded, "pbkdf2_"), strings.HasPrefix(encoded, "$pbkdf2-"), strings.HasPrefix(encoded, "$pbkdf2$"):
		return (PBKDF2Verifier{}).Verify(ctx, password, encoded)
	case Argon2Verifier.CanVerify(encoded):
		match = verifyArgon2(password, encoded)
	case ScryptVerifier.CanVerify(encoded):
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

// ImportedHashVerifier adapts a built-in migration hash format to Service's
// ordered LegacyVerifiers. New native credentials always use PBKDF2PasswordHasher.
type ImportedHashVerifier string

const (
	// Argon2Verifier verifies argon2d, argon2i and argon2id PHC hashes.
	Argon2Verifier ImportedHashVerifier = "argon2"
	// BcryptVerifier verifies $2a$, $2b$ and $2y$ bcrypt hashes.
	BcryptVerifier ImportedHashVerifier = "bcrypt"
	// ScryptVerifier verifies $scrypt$ PHC hashes.
	ScryptVerifier ImportedHashVerifier = "scrypt"
)

// ID returns the verifier name.
func (v ImportedHashVerifier) ID() string { return string(v) }

// CanVerify reports whether encoded is in this verifier's format.
func (v ImportedHashVerifier) CanVerify(encoded string) bool {
	switch v {
	case Argon2Verifier:
		return strings.HasPrefix(encoded, "$argon2d$") || strings.HasPrefix(encoded, "$argon2i$") || strings.HasPrefix(encoded, "$argon2id$")
	case BcryptVerifier:
		return strings.HasPrefix(encoded, "$2a$") || strings.HasPrefix(encoded, "$2b$") || strings.HasPrefix(encoded, "$2y$")
	case ScryptVerifier:
		return strings.HasPrefix(encoded, "$scrypt$")
	default:
		return false
	}
}

// Verify checks password against encoded in constant time.
func (v ImportedHashVerifier) Verify(ctx context.Context, password, encoded string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !v.CanVerify(encoded) {
		return false, nil
	}
	return VerifyImportedPassword(ctx, password, encoded)
}

func verifyArgon2(password, encoded string) bool {
	h, err := ParsePHC(encoded)
	if err != nil || len(h.Params) != 3 || len(h.Salt) < 8 || len(h.Salt) > 256 || len(h.Hash) < 4 || len(h.Hash) > 128 {
		return false
	}
	version := argon2crypto.Version10
	if h.Version != nil {
		version = *h.Version
	}
	if version != argon2crypto.Version10 && version != argon2crypto.Version13 {
		return false
	}
	var mode int
	switch h.ID {
	case "argon2d":
		mode = argon2crypto.Argon2d
	case "argon2i":
		mode = argon2crypto.Argon2i
	case "argon2id":
		mode = argon2crypto.Argon2id
	default:
		return false
	}
	memory, em := strconv.ParseUint(h.Params["m"], 10, 32)
	passes, et := strconv.ParseUint(h.Params["t"], 10, 32)
	lanes, ep := strconv.ParseUint(h.Params["p"], 10, 8)
	if em != nil || et != nil || ep != nil || lanes < 1 || lanes > 16 || memory < 8*lanes || memory > 65536 || passes < 1 || passes > 10 || memory*passes > 262144 {
		return false
	}
	got := argon2crypto.Key(mode, version, []byte(password), h.Salt, uint32(passes), uint32(memory), uint8(lanes), uint32(len(h.Hash)))
	return subtle.ConstantTimeCompare(got, h.Hash) == 1
}
