package external

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

const (
	// AppleAudience is the aud of an Apple client secret.
	AppleAudience = "https://appleid.apple.com"
	// MaxAppleClientSecretLifetime is the longest lifetime Apple accepts for a
	// client secret, about six months.
	MaxAppleClientSecretLifetime = 15777000 * time.Second
	// DefaultAppleClientSecretLifetime is the client secret lifetime used when
	// none is set, 180 days.
	DefaultAppleClientSecretLifetime = 15552000 * time.Second
)

// AppleClientSecretOptions configures NewAppleClientSecretFactory with the
// team, key and service IDs from the Apple developer account.
type AppleClientSecretOptions struct {
	TeamID, KeyID, ClientID string
	// PrivateKey contains Apple's PKCS#8 .p8 PEM or its base64 body.
	PrivateKey oauth2.Secret
	Clock      oauth2.Clock
	Lifetime   time.Duration
	// RenewBefore defaults to one hour. Set it to a pointer to zero to
	// reuse the assertion until the moment of expiry.
	RenewBefore *time.Duration
}

// AppleClientSecretFactory returns a signed client secret for Apple's token
// endpoint.
type AppleClientSecretFactory func(context.Context) (string, error)

// NewAppleClientSecretFactory validates the key and registration at startup.
// Overlapping exchanges share a cached ES256 assertion.
func NewAppleClientSecretFactory(o AppleClientSecretOptions) (AppleClientSecretFactory, error) {
	teamID, keyID, clientID := strings.TrimSpace(o.TeamID), strings.TrimSpace(o.KeyID), strings.TrimSpace(o.ClientID)
	if teamID == "" || keyID == "" || clientID == "" || o.Clock == nil {
		return nil, &Error{"apple", Configuration, "set the team ID, key ID, client ID and clock"}
	}
	ttl := o.Lifetime
	if ttl == 0 {
		ttl = DefaultAppleClientSecretLifetime
	}
	renew := time.Hour
	if o.RenewBefore != nil {
		renew = *o.RenewBefore
	}
	if ttl < time.Second || ttl > MaxAppleClientSecretLifetime || ttl%time.Second != 0 || renew < 0 || renew%time.Second != 0 {
		return nil, &Error{"apple", Configuration, "invalid client secret lifetime or renewal window"}
	}
	encoded := bytes.TrimSpace([]byte(o.PrivateKey.Expose()))
	var der []byte
	if bytes.HasPrefix(encoded, []byte("-----BEGIN")) {
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, &Error{"apple", Configuration, "expected one PKCS#8 private key"}
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
		if err != nil {
			return nil, &Error{"apple", Configuration, "invalid base64 PKCS#8 private key"}
		}
	}
	private, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := private.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, &Error{"apple", Configuration, "expected a P-256 private key in PKCS#8 format"}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithHeader("kid", keyID))
	if err != nil {
		return nil, &Error{"apple", Configuration, "invalid Apple signing key"}
	}
	var mu sync.Mutex
	var cached string
	var issued, expires int64
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		now := o.Clock().Unix()
		if cached != "" && issued <= now && now < expires-int64(renew/time.Second) {
			return cached, nil
		}
		exp := now + int64(ttl/time.Second)
		claims, err := json.Marshal(map[string]any{"iss": teamID, "sub": clientID, "aud": AppleAudience, "iat": now, "exp": exp})
		if err != nil {
			return "", err
		}
		signed, err := signer.Sign(claims)
		if err != nil {
			return "", err
		}
		value, err := signed.CompactSerialize()
		if err != nil {
			return "", err
		}
		cached, issued, expires = value, now, exp
		return value, nil
	}, nil
}

// GenerateAppleClientSecret creates one assertion. A long-lived provider can
// instead share a factory across token exchanges.
func GenerateAppleClientSecret(ctx context.Context, o AppleClientSecretOptions) (string, error) {
	makeSecret, err := NewAppleClientSecretFactory(o)
	if err != nil {
		return "", err
	}
	return makeSecret(ctx)
}
