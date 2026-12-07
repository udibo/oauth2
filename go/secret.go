package oauth2

import (
	"crypto/subtle"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
)

// SecretPlaceholder is what a [Secret] prints, logs and marshals instead of
// its value. It is never a valid secret: a store that saved a secret without
// calling [Secret.Expose] holds this text, so the library refuses it as a
// presented credential before any store lookup, and [NewSecret] refuses to
// wrap it.
const SecretPlaceholder = "[REDACTED]"

// ErrSecretPlaceholder reports an attempt to wrap [SecretPlaceholder].
var ErrSecretPlaceholder = errors.New(`a secret cannot be "[REDACTED]": that text is what a secret prints, so a store saved it without calling Expose`)

// ErrSecretEncode reports an attempt to hand a [Secret] to a database driver
// or binary encoder. Pass [Secret.Expose] instead, so a store never saves
// [SecretPlaceholder] by accident.
var ErrSecretEncode = errors.New("oauth2.Secret cannot be encoded directly: pass secret.Expose() to the store")

// IsSecretPlaceholder reports whether value is [SecretPlaceholder].
func IsSecretPlaceholder(value string) bool { return value == SecretPlaceholder }

// Secret holds a string that must not leak: an access or refresh token, an
// authorization, device or one-time code, a client secret, a PKCE verifier,
// a session id, a TOTP secret, a recovery code or a private key.
//
// fmt, log/slog and encoding/json output is [SecretPlaceholder]. Read the value with [Secret.Expose] only where it
// must leave the process or reach a store, and compare with [Secret.Equal]
// or [Secret.EqualString], which compare every byte and never match an empty
// secret. Secret values cannot be compared with == or used as map keys. The
// zero value is the empty secret.
//
// The value sits behind a pointer, so fmt prints an address, not the value,
// when a Secret is reached through an unexported struct field (where fmt
// cannot call Format). Dumpers that follow pointers, such as go-spew and
// testify's failure output, still show it.
//
// A store calls Expose when it persists a secret field and [NewSecret] when
// it reads one back. database/sql drivers and binary encoders get
// [ErrSecretEncode] instead of a value, and unmarshaling the placeholder
// fails, so a secret saved without Expose fails loudly.
type Secret struct {
	_     [0]func()
	value *string
}

// NewSecret wraps value. It returns [ErrSecretPlaceholder] for
// [SecretPlaceholder]. An empty value is allowed; each site that needs a
// value refuses an empty one there.
func NewSecret(value string) (Secret, error) {
	if IsSecretPlaceholder(value) {
		return Secret{}, ErrSecretPlaceholder
	}
	return secret(value), nil
}

// MustSecret is [NewSecret] for constants and tests; it panics on
// [SecretPlaceholder]. Never use it on request, store or remote input: use
// NewSecret and handle the error.
func MustSecret(value string) Secret {
	s, err := NewSecret(value)
	if err != nil {
		panic(err)
	}
	return s
}

// Expose returns the secret value.
func (s Secret) Expose() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// IsEmpty reports whether the secret is the empty string.
func (s Secret) IsEmpty() bool { return s.value == nil }

// Equal compares two secrets in constant time for a given length. It is false
// when either secret is empty, so an absent secret never matches.
func (s Secret) Equal(other Secret) bool { return s.EqualString(other.Expose()) }

// EqualString compares the secret with a presented string in constant time
// for a given length. It is false when either side is empty.
func (s Secret) EqualString(other string) bool {
	if s.value == nil || other == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(*s.value), []byte(other)) == 1
}

// String returns [SecretPlaceholder].
func (Secret) String() string { return SecretPlaceholder }

// GoString returns oauth2.Secret([REDACTED]) for %#v.
func (Secret) GoString() string { return "oauth2.Secret(" + SecretPlaceholder + ")" }

// Format writes the placeholder for every verb, so %d, %x and %+v do not
// print the value either.
func (s Secret) Format(f fmt.State, verb rune) {
	switch {
	case verb == 'v' && f.Flag('#'):
		_, _ = f.Write([]byte(s.GoString()))
	case verb == 'q':
		_, _ = f.Write([]byte(strconv.Quote(SecretPlaceholder)))
	default:
		_, _ = f.Write([]byte(SecretPlaceholder))
	}
}

// LogValue returns the placeholder for log/slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(SecretPlaceholder) }

// MarshalJSON writes the placeholder. Wire bodies that need the value build
// it from Expose.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + SecretPlaceholder + `"`), nil }

// UnmarshalJSON wraps a JSON string, refusing [SecretPlaceholder].
func (s *Secret) UnmarshalJSON(data []byte) error {
	var value string
	if err := jsonUnmarshalString(data, &value); err != nil {
		return err
	}
	wrapped, err := NewSecret(value)
	if err != nil {
		return err
	}
	*s = wrapped
	return nil
}

// MarshalText refuses with [ErrSecretEncode]. Drivers and encoders that fall
// back to encoding.TextMarshaler would otherwise store the placeholder.
func (Secret) MarshalText() ([]byte, error) { return nil, ErrSecretEncode }

// UnmarshalText wraps text, refusing [SecretPlaceholder].
func (s *Secret) UnmarshalText(text []byte) error {
	wrapped, err := NewSecret(string(text))
	if err != nil {
		return err
	}
	*s = wrapped
	return nil
}

// Value refuses with [ErrSecretEncode], so database/sql drivers never store
// the placeholder in place of the value.
func (Secret) Value() (driver.Value, error) { return nil, ErrSecretEncode }

// MarshalBinary refuses with [ErrSecretEncode], so gob and binary-first
// encoders never store the placeholder in place of the value.
func (Secret) MarshalBinary() ([]byte, error) { return nil, ErrSecretEncode }

// Scan wraps a string or []byte column value read by database/sql, refusing
// [SecretPlaceholder]. NULL scans as the empty secret.
func (s *Secret) Scan(src any) error {
	var value string
	switch v := src.(type) {
	case nil:
	case string:
		value = v
	case []byte:
		value = string(v)
	default:
		return fmt.Errorf("oauth2.Secret cannot scan %T", src)
	}
	wrapped, err := NewSecret(value)
	if err != nil {
		return err
	}
	*s = wrapped
	return nil
}

func jsonUnmarshalString(data []byte, dst *string) error { return json.Unmarshal(data, dst) }

// secret wraps a value the library made itself, which is never the placeholder.
func secret(value string) Secret {
	if value == "" {
		return Secret{}
	}
	return Secret{value: &value}
}
