// Package identity provides account credentials and multifactor authentication.
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var base32Secret = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewTOTPSecret() string {
	var secret [20]byte
	rand.Read(secret[:])
	return base32Secret.EncodeToString(secret[:])
}

func DecodeTOTPSecret(s string) ([]byte, error) {
	s = strings.Map(func(c rune) rune {
		if unicode.IsSpace(c) {
			return -1
		}
		return unicode.ToUpper(c)
	}, s)
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, errors.New("empty TOTP secret")
	}
	return base32Secret.DecodeString(s)
}

// TOTP configures the generator. The zero value uses SHA-1, six digits
// and a 30-second period, as in most authenticator applications.
type TOTP struct {
	Algorithm string
	Digits    int
	Period    time.Duration
}
type totpParams struct {
	hash    func() hash.Hash
	digits  int
	period  int64
	modulus uint64
}

func (t TOTP) params() (totpParams, error) {
	p := totpParams{digits: t.Digits, modulus: 1}
	if p.digits == 0 {
		p.digits = 6
	}
	if t.Period == 0 {
		t.Period = 30 * time.Second
	}
	if p.digits < 6 || p.digits > 8 || t.Period < time.Second || t.Period%time.Second != 0 {
		return p, errors.New("TOTP requires 6 to 8 digits and a positive period in whole seconds")
	}
	p.period = int64(t.Period / time.Second)
	switch t.Algorithm {
	case "", "SHA-1":
		p.hash = sha1.New
	case "SHA-256":
		p.hash = sha256.New
	case "SHA-512":
		p.hash = sha512.New
	default:
		return p, errors.New("unknown TOTP algorithm")
	}
	for range p.digits {
		p.modulus *= 10
	}
	return p, nil
}

// ProvisioningURI builds an otpauth URI for an authenticator app from a
// base32 secret. The issuer and account label are escaped separately.
func (t TOTP) ProvisioningURI(secret, issuer, account string) (string, error) {
	params, err := t.params()
	if err != nil {
		return "", err
	}
	raw, err := DecodeTOTPSecret(secret)
	if err != nil || len(raw) == 0 {
		return "", errors.New("invalid base32 provisioning secret")
	}
	if issuer == "" || account == "" {
		return "", errors.New("provisioning requires issuer and account labels")
	}
	algorithm := strings.ReplaceAll(t.Algorithm, "-", "")
	if algorithm == "" {
		algorithm = "SHA1"
	}
	escape := func(label string) string { return strings.ReplaceAll(url.QueryEscape(label), "+", "%20") }
	q := url.Values{"secret": {base32Secret.EncodeToString(raw)}, "issuer": {issuer}, "algorithm": {algorithm}, "digits": {strconv.Itoa(params.digits)}, "period": {strconv.FormatInt(params.period, 10)}}
	return "otpauth://totp/" + escape(issuer) + ":" + escape(account) + "?" + strings.ReplaceAll(q.Encode(), "+", "%20"), nil
}

func (p totpParams) code(secret []byte, step int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(step))
	mac := hmac.New(p.hash, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", p.digits, uint64(value)%p.modulus)
}
func (t TOTP) Code(secret []byte, at time.Time) (string, error) {
	p, err := t.params()
	if err != nil {
		return "", err
	}
	if len(secret) == 0 || at.Unix() < 0 {
		return "", errors.New("TOTP requires a secret and a nonnegative timestamp")
	}
	return p.code(secret, at.Unix()/p.period), nil
}

// Match returns the matching step. The caller must atomically spend it
// against the same enrolled credential before accepting the second factor.
func (t TOTP) Match(secret []byte, code string, at time.Time, window int) (int64, bool, error) {
	p, err := t.params()
	if err != nil {
		return 0, false, err
	}
	if len(secret) == 0 || at.Unix() < 0 || window < 0 || window > 10 {
		return 0, false, errors.New("invalid TOTP verification parameters")
	}
	code = strings.Join(strings.Fields(code), "")
	if len(code) != p.digits {
		return 0, false, nil
	}
	step := at.Unix() / p.period
	match := int64(-1)
	for offset := -int64(window); offset <= int64(window); offset++ {
		candidate := step + offset
		if candidate < 0 {
			continue
		}
		equal := subtle.ConstantTimeCompare([]byte(code), []byte(p.code(secret, candidate)))
		if equal == 1 && match < 0 {
			match = candidate
		}
	}
	return match, match >= 0, nil
}

const RecoveryCodeLength = 16

const recoveryAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func NormalizeRecoveryCode(value string) string {
	return strings.Map(func(c rune) rune {
		c = unicode.ToUpper(c)
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			return c
		}
		return -1
	}, value)
}
func RecoveryHash(code string) string {
	digest := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(digest[:])
}

// MatchRecoveryCode returns the index of a matching stored hash and scans
// the full list. Redeeming a code requires an atomic store operation.
func MatchRecoveryCode(code string, hashes []string) (int, bool) {
	return matchRecoveryHash(RecoveryHash(code), hashes)
}
func matchRecoveryHash(hash string, hashes []string) (int, bool) {
	index := -1
	for i, stored := range hashes {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(stored)) == 1 && index < 0 {
			index = i
		}
	}
	return index, index >= 0
}

type RecoveryCode struct{ Code, Hash string }

func NewRecoveryCodes(count int) ([]RecoveryCode, error) {
	if count <= 0 {
		return nil, errors.New("positive recovery code count required")
	}
	codes := make([]RecoveryCode, count)
	for i := range codes {
		var raw [RecoveryCodeLength]byte
		rand.Read(raw[:])
		for j, b := range raw {
			raw[j] = recoveryAlphabet[b&31]
		}
		code := string(raw[:8]) + "-" + string(raw[8:])
		codes[i] = RecoveryCode{code, RecoveryHash(code)}
	}
	return codes, nil
}

type TOTPRecord struct {
	Secret, Pending string
	LastStep        int64
}

// MFAStore's activation, step advancement and hash consumption must be atomic.
// AdvanceTOTP checks the active secret and the prior step in the same write.
type MFAStore interface {
	GetTOTP(context.Context, string) (*TOTPRecord, error)
	SetPendingTOTP(ctx context.Context, user, secret string) error
	ActivateTOTP(ctx context.Context, user, expectedSecret string, step int64) (bool, error)
	ClearTOTP(context.Context, string) error
	AdvanceTOTP(ctx context.Context, user, expectedSecret string, step int64) (bool, error)
	RecoveryHashes(context.Context, string) ([]string, error)
	SetRecoveryHashes(ctx context.Context, user string, hashes []string) error
	ConsumeRecoveryHash(ctx context.Context, user, hash string) (bool, error)
}
type MFA struct {
	Store  MFAStore
	Clock  func() time.Time
	TOTP   TOTP
	Window int
}

func (m MFA) BeginEnrollment(ctx context.Context, user string) (string, error) {
	if user == "" || m.Store == nil || m.Clock == nil {
		return "", errors.New("MFA requires a store, clock and user")
	}
	if _, err := m.TOTP.params(); err != nil {
		return "", err
	}
	if m.Window < 0 || m.Window > 10 {
		return "", errors.New("invalid TOTP window")
	}
	secret := NewTOTPSecret()
	if err := m.Store.SetPendingTOTP(ctx, user, secret); err != nil {
		return "", err
	}
	return secret, nil
}
func (m MFA) ConfirmEnrollment(ctx context.Context, user, code string) (bool, error) {
	return m.verify(ctx, user, code, true)
}
func (m MFA) VerifyTOTP(ctx context.Context, user, code string) (bool, error) {
	return m.verify(ctx, user, code, false)
}
func (m MFA) verify(ctx context.Context, user, code string, pending bool) (bool, error) {
	if user == "" || m.Store == nil || m.Clock == nil {
		return false, errors.New("MFA requires a store, clock and user")
	}
	r, err := m.Store.GetTOTP(ctx, user)
	if err != nil || r == nil {
		return false, err
	}
	secret := r.Secret
	if pending {
		secret = r.Pending
	}
	if secret == "" {
		return false, nil
	}
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return false, err
	}
	step, matched, err := m.TOTP.Match(key, code, m.Clock(), m.Window)
	if !matched || err != nil {
		return false, err
	}
	if pending {
		return m.Store.ActivateTOTP(ctx, user, secret, step)
	}
	return m.Store.AdvanceTOTP(ctx, user, secret, step)
}
func (m MFA) VerifyRecoveryCode(ctx context.Context, user, code string) (bool, error) {
	if m.Store == nil || user == "" {
		return false, errors.New("MFA requires a store and user")
	}
	if len(NormalizeRecoveryCode(code)) != RecoveryCodeLength {
		return false, nil
	}
	return m.Store.ConsumeRecoveryHash(ctx, user, RecoveryHash(code))
}
