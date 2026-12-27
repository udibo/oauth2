package identity

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const argonSettings = "v=19,m=32768,p=1"

// Argon2idPasswordHasher creates version 19 credentials using 32 MiB, two
// passes and one lane. Share the hasher across concurrent sign-ins.
type Argon2idPasswordHasher struct{ slots chan struct{} }

// NewArgon2idPasswordHasher permits two concurrent derivations.
func NewArgon2idPasswordHasher() *Argon2idPasswordHasher {
	return &Argon2idPasswordHasher{slots: make(chan struct{}, 2)}
}

func (h *Argon2idPasswordHasher) derive(ctx context.Context, password string, salt []byte, memory uint32) ([]byte, error) {
	if h == nil || h.slots == nil {
		return nil, errors.New("use NewArgon2idPasswordHasher")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-h.slots }()
	key := argon2.IDKey([]byte(password), salt, 2, memory, 1, 32)
	return key, ctx.Err()
}

// Hash returns a credential with 16 fresh salt bytes.
func (h *Argon2idPasswordHasher) Hash(ctx context.Context, password string) (PasswordCredential, error) {
	salt, err := NewPasswordSalt(16)
	if err != nil {
		return PasswordCredential{}, err
	}
	raw, err := hex.DecodeString(salt)
	if err != nil {
		return PasswordCredential{}, err
	}
	key, err := h.derive(ctx, password, raw, 32768)
	if err != nil {
		return PasswordCredential{}, err
	}
	return PasswordCredential{Hash: hex.EncodeToString(key), Salt: salt, Params: &PasswordParams{Algorithm: "argon2id", Iterations: 2, Settings: argonSettings}}, nil
}

// Verify accepts only supported settings and fixed-width, canonical hex.
func (h *Argon2idPasswordHasher) Verify(ctx context.Context, password string, c PasswordCredential) (bool, error) {
	var memory uint32
	if p := c.Params; p != nil && p.Algorithm == "argon2id" && p.Iterations == 2 {
		switch p.Settings {
		case argonSettings:
			memory = 32768
		case "v=19,m=19456,p=1":
			memory = 19456
		case "v=19,m=65536,p=1":
			memory = 65536
		}
	}
	if memory != 0 && len(c.Salt) == 32 && len(c.Hash) == 64 && strings.ToLower(c.Salt) == c.Salt {
		salt, err := hex.DecodeString(c.Salt)
		if err == nil {
			key, err := h.derive(ctx, password, salt, memory)
			if err != nil {
				return false, err
			}
			return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(key)), []byte(c.Hash)) == 1, nil
		}
	}
	_, err := h.Hash(ctx, password)
	return false, err
}

// NeedsRehash upgrades smaller profiles without reducing larger ones.
func (h *Argon2idPasswordHasher) NeedsRehash(c PasswordCredential) bool {
	return c.Params != nil && c.Params.Settings == "v=19,m=19456,p=1"
}

// MixedPasswordHasher reads both native algorithms. The zero-value options
// to NewMixedPasswordHasher keep PBKDF2 writes and preserve Argon2id records.
type MixedPasswordHasher struct {
	pb                  PBKDF2PasswordHasher
	pbKey               func(context.Context, string, string, int) ([]byte, error)
	argonKey            func(context.Context, string, []byte, uint32) ([]byte, error)
	writeArgon, reverse bool
}

// MixedPasswordOptions separates opting into writes from deliberate reverse migration.
type MixedPasswordOptions struct {
	WriteArgon2id       bool
	MigrateFromArgon2id bool
	PBKDF2              PBKDF2PasswordHasher
}

// NewMixedPasswordHasher refuses contradictory migration directions.
func NewMixedPasswordHasher(options MixedPasswordOptions) (*MixedPasswordHasher, error) {
	if options.WriteArgon2id && options.MigrateFromArgon2id {
		return nil, errors.New("conflicting password migration directions")
	}
	n, _, err := options.PBKDF2.limits()
	if err != nil {
		return nil, err
	}
	if n > 10_000_000 {
		return nil, errors.New("mixed PBKDF2 budget exceeds 10,000,000 iterations")
	}
	return &MixedPasswordHasher{options.PBKDF2, boundedPasswordHash, NewArgon2idPasswordHasher().derive, options.WriteArgon2id, options.MigrateFromArgon2id}, nil
}

// Hash uses the same schedule for account creation and unknown sign-ins.
func (h *MixedPasswordHasher) Hash(ctx context.Context, password string) (PasswordCredential, error) {
	c, _, err := h.work(ctx, password, nil)
	return c, err
}

// Verify checks only the digest for the stored profile, after all derivations.
func (h *MixedPasswordHasher) Verify(ctx context.Context, password string, c PasswordCredential) (bool, error) {
	_, ok, err := h.work(ctx, password, &c)
	return ok, err
}

func (h *MixedPasswordHasher) work(ctx context.Context, password string, row *PasswordCredential) (PasswordCredential, bool, error) {
	var out PasswordCredential
	if h == nil || h.pbKey == nil {
		return out, false, errors.New("use NewMixedPasswordHasher")
	}
	budget, _, _ := h.pb.limits()
	salt, err := NewPasswordSalt(16)
	if err != nil {
		return out, false, err
	}
	raw, _ := hex.DecodeString(salt)
	n, pbSalt, expected := budget, salt, passwordEqualizationSalt+passwordEqualizationSalt
	var argonProfile string
	var usePB bool
	if row != nil && len(row.Hash) == 64 && row.Salt != "" {
		p := row.Params
		if p == nil || (p.Algorithm == PBKDF2SHA256 && p.Settings == "") {
			cost := LegacyPasswordIterations
			if p != nil {
				cost = p.Iterations
			}
			if cost > 0 && cost <= budget {
				usePB, n, pbSalt, expected = true, cost, row.Salt, strings.ToLower(row.Hash)
			}
		} else if p.Algorithm == "argon2id" && p.Iterations == 2 && len(row.Salt) == 32 && row.Salt == strings.ToLower(row.Salt) {
			if decoded, e := hex.DecodeString(row.Salt); e == nil {
				raw, argonProfile, expected = decoded, p.Settings, row.Hash
			}
		}
	}
	key, err := h.pbKey(ctx, password, pbSalt, n)
	if err != nil {
		return out, false, err
	}
	if _, err = h.pbKey(ctx, password, passwordEqualizationSalt, budget-n+1); err != nil {
		return out, false, err
	}
	digest := hex.EncodeToString(key)
	match := subtle.ConstantTimeCompare([]byte(expected), []byte(digest)) == 1 && usePB
	params := PasswordParams{Algorithm: PBKDF2SHA256, Iterations: budget}
	for _, memory := range []uint32{19456, 32768, 65536} {
		key, err := h.argonKey(ctx, password, raw, memory)
		if err != nil {
			return out, false, err
		}
		value := hex.EncodeToString(key)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(value)) == 1 && argonProfile == "v=19,m="+strconv.Itoa(int(memory))+",p=1" {
			match = true
		}
		if h.writeArgon && memory == 32768 {
			digest = value
			params = PasswordParams{Algorithm: "argon2id", Iterations: 2, Settings: argonSettings}
		}
	}
	if row == nil {
		out = PasswordCredential{Salt: salt, Hash: digest, Params: &params}
	}
	return out, match, ctx.Err()
}

// NeedsRehash is consulted only after successful verification.
func (h *MixedPasswordHasher) NeedsRehash(c PasswordCredential) bool {
	if c.Params != nil && c.Params.Algorithm == "argon2id" {
		return h.reverse || h.writeArgon && c.Params.Settings == "v=19,m=19456,p=1"
	}
	return (c.Params == nil || c.Params.Algorithm == PBKDF2SHA256) && (h.writeArgon || h.pb.NeedsRehash(c))
}
