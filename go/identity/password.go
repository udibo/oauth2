package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"runtime"
	"strconv"
	"strings"

	"github.com/udibo/oauth2/go/oauthcrypto"
)

const (
	// PBKDF2SHA256 is the algorithm name of native password hashes.
	PBKDF2SHA256 = "pbkdf2-sha256"
	// DefaultPasswordIterations is the PBKDF2 work factor for new hashes.
	DefaultPasswordIterations = 600000
	// LegacyPasswordIterations is the work factor assumed for a stored hash
	// without parameters.
	LegacyPasswordIterations = 100000
	passwordEqualizationSalt = "00000000000000000000000000000000"
)

// PasswordParams records how a password hash was made.
type PasswordParams struct {
	Algorithm  string `json:"algorithm"`
	Iterations int    `json:"iterations"`
	Settings   string `json:"settings,omitempty"`
}

// PasswordCredential is a stored password hash, its salt and its parameters,
// encoded for storage.
type PasswordCredential struct {
	Hash   string          `json:"hash"`
	Salt   string          `json:"salt"`
	Params *PasswordParams `json:"params,omitempty"`
}

// PBKDF2PasswordHasher mints the reference PBKDF2 format. MaxIterations can
// bound the work spent on stored credentials. It defaults to ten million.
// At most GOMAXPROCS hashes run at once in a process; the rest wait their
// turn or give up when their context ends, so a burst of sign-ins cannot
// take every CPU.
type PBKDF2PasswordHasher struct{ Iterations, MaxIterations int }

func (h PBKDF2PasswordHasher) limits() (int, int, error) {
	n, limit := h.Iterations, h.MaxIterations
	if n == 0 {
		n = DefaultPasswordIterations
	}
	if limit == 0 {
		limit = 10000000
	}
	if n < 1 || limit < n {
		return 0, 0, errors.New("invalid password work factor")
	}
	return n, limit, nil
}

// NewPasswordSalt generates a lowercase hexadecimal salt. A zero size
// selects 16 random bytes, the size used by PBKDF2PasswordHasher.
func NewPasswordSalt(size int) (string, error) {
	if size == 0 {
		size = 16
	}
	if size < 1 || size > 65536 {
		return "", errors.New("salt size out of range")
	}
	salt := make([]byte, size)
	rand.Read(salt)
	return hex.EncodeToString(salt), nil
}

var hashSlots = make(chan struct{}, runtime.GOMAXPROCS(0))

func boundedPasswordHash(ctx context.Context, password, salt string, iterations int) ([]byte, error) {
	select {
	case hashSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-hashSlots }()
	return oauthcrypto.PasswordHash(password, salt, iterations)
}

func remainingPasswordIterations(current, completed int) int {
	if completed <= 0 {
		return current
	}
	if completed > current {
		return 0
	}
	return current - completed + 1
}

func spendRemainingPasswordWork(ctx context.Context, password string, current, completed int) error {
	remaining := remainingPasswordIterations(current, completed)
	if remaining == 0 {
		return nil
	}
	_, err := boundedPasswordHash(ctx, password, passwordEqualizationSalt, remaining)
	return err
}

// Hash returns a new credential for password with a random salt. Its second
// derivation gives unknown-account sign-in the same work budget as Verify.
func (h PBKDF2PasswordHasher) Hash(ctx context.Context, password string) (PasswordCredential, error) {
	var c PasswordCredential
	if err := ctx.Err(); err != nil {
		return c, err
	}
	n, _, err := h.limits()
	if err != nil {
		return c, err
	}
	s, err := NewPasswordSalt(0)
	if err != nil {
		return c, err
	}
	raw, err := boundedPasswordHash(ctx, password, s, n)
	if err != nil {
		return c, err
	}
	if err := spendRemainingPasswordWork(ctx, password, n, n); err != nil {
		return c, err
	}
	if err := ctx.Err(); err != nil {
		return c, err
	}
	return PasswordCredential{Hash: hex.EncodeToString(raw), Salt: s, Params: &PasswordParams{Algorithm: PBKDF2SHA256, Iterations: n}}, nil
}

// Verify checks password against c in constant time, then fills a lower stored
// work factor to the same two-derivation budget Hash spends.
func (h PBKDF2PasswordHasher) Verify(ctx context.Context, password string, c PasswordCredential) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	current, limit, err := h.limits()
	if err != nil {
		return false, err
	}
	n := LegacyPasswordIterations
	if c.Params != nil {
		if c.Params.Algorithm != PBKDF2SHA256 || c.Params.Settings != "" {
			return false, spendRemainingPasswordWork(ctx, password, current, 0)
		}
		n = c.Params.Iterations
	}
	if n <= 0 || n > limit || c.Salt == "" || len(c.Hash) != 64 {
		return false, spendRemainingPasswordWork(ctx, password, current, 0)
	}
	want, err := hex.DecodeString(c.Hash)
	if err != nil {
		return false, spendRemainingPasswordWork(ctx, password, current, 0)
	}
	got, err := boundedPasswordHash(ctx, password, c.Salt, n)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	verified := subtle.ConstantTimeCompare(want, got) == 1
	if err := spendRemainingPasswordWork(ctx, password, current, n); err != nil {
		return false, err
	}
	return verified, nil
}

// NeedsRehash reports whether c uses weaker parameters than this hasher and
// should be replaced after a successful sign-in.
func (h PBKDF2PasswordHasher) NeedsRehash(c PasswordCredential) bool {
	n, _, err := h.limits()
	if err != nil {
		return true
	}
	if c.Params == nil {
		return LegacyPasswordIterations < n
	}
	return c.Params.Algorithm != PBKDF2SHA256 || c.Params.Iterations < n
}

// PHCHash is a parsed PHC string ($id$v=...$params$salt$hash).
type PHCHash struct {
	ID         string
	Version    *int
	Params     map[string]string
	Salt, Hash []byte
}

// ParsePHC decodes an imported password hash without running its algorithm.
func ParsePHC(value string) (*PHCHash, error) {
	return parsePHC(value, false)
}

func parsePHC(value string, allowPadding bool) (*PHCHash, error) {
	invalid := errors.New("invalid PHC password hash")
	if !strings.HasPrefix(value, "$") {
		return nil, invalid
	}
	fields := strings.Split(value[1:], "$")
	if fields[0] == "" {
		return nil, invalid
	}
	p := &PHCHash{ID: fields[0], Params: map[string]string{}}
	fields = fields[1:]
	if len(fields) > 0 && strings.HasPrefix(fields[0], "v=") {
		v, err := strconv.ParseUint(fields[0][2:], 10, 31)
		if err != nil {
			return nil, invalid
		}
		p.Version = new(int(v))
		fields = fields[1:]
	}
	if len(fields) > 0 && strings.Contains(fields[0], "=") {
		for _, part := range strings.Split(fields[0], ",") {
			k, v, ok := strings.Cut(part, "=")
			if !ok || k == "" || v == "" {
				return nil, invalid
			}
			if _, duplicate := p.Params[k]; duplicate {
				return nil, invalid
			}
			p.Params[k] = v
		}
		fields = fields[1:]
	}
	if len(fields) > 2 {
		return nil, invalid
	}
	for i, f := range fields {
		if f == "" {
			return nil, invalid
		}
		data, err := decodePasswordBase64(f, allowPadding)
		if err != nil {
			return nil, invalid
		}
		if i == 0 {
			p.Salt = data
		} else {
			p.Hash = data
		}
	}
	return p, nil
}

func decodePasswordBase64(value string, allowPadding bool) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("invalid password base64")
	}
	encoding := base64.RawStdEncoding
	if allowPadding && strings.HasSuffix(value, "=") {
		encoding = base64.StdEncoding
	}
	return encoding.Strict().DecodeString(value)
}
