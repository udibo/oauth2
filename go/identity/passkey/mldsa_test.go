//go:build go1.27

package passkey_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/udibo/oauth2/go/identity/passkey"
)

func TestMLDSAPasskey(t *testing.T) {
	for _, tc := range []struct {
		alg    passkey.Algorithm
		params mldsa.Parameters
	}{
		{passkey.MLDSA44, mldsa.MLDSA44()}, {passkey.MLDSA65, mldsa.MLDSA65()}, {passkey.MLDSA87, mldsa.MLDSA87()},
	} {
		t.Run(fmt.Sprint(tc.alg), func(t *testing.T) {
			a := setup(t)
			key, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			public := toCBOR(t, map[int]any{1: int(webauthncose.AKP), 3: int(tc.alg), -1: key.PublicKey().Bytes()})
			if _, err := a.registerKey(t, public, map[string]any{}); !errors.Is(err, passkey.ErrInvalid) {
				t.Fatal("unrequested algorithm registered", err)
			}
			configured := []passkey.Algorithm{tc.alg, passkey.ES256}
			a.s, err = passkey.New(passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store, Origins: []string{origin}, Algorithms: configured})
			if err != nil {
				t.Fatal(err)
			}
			configured[0] = passkey.RS256
			c, err := a.s.BeginRegistration(t.Context(), "browser", passkey.User{ID: "alice", Name: "Alice"})
			if err != nil {
				t.Fatal(err)
			}
			prefs := c.Options["pubKeyCredParams"].([]map[string]any)
			if len(prefs) != 2 || prefs[0]["alg"] != int(tc.alg) {
				t.Fatal("registration algorithm settings changed", prefs)
			}
			registration, err := a.registerKey(t, public, map[string]any{})
			if err != nil || len(registration.Credential.PublicKey) == 0 {
				t.Fatal("AKP registration", err)
			}
			if _, err := a.registerKey(t, public, map[string]any{}); !errors.Is(err, passkey.ErrDuplicate) {
				t.Fatal("duplicate registration", err)
			}
			assertion := func(step uint32, tamper bool) (*passkey.Verification, error) {
				t.Helper()
				c, err := a.s.BeginAuthentication(t.Context(), "browser", "alice")
				if err != nil {
					t.Fatal(err)
				}
				raw := data(0x0d, step)
				clientData := a.ceremonyData(t, "webauthn.get", c, origin)
				h := sha256.Sum256(clientData)
				sig, err := key.Sign(nil, append(bytes.Clone(raw), h[:]...), &mldsa.Options{})
				if err != nil {
					t.Fatal(err)
				}
				if tamper {
					sig[0] ^= 1
				}
				id := enc.EncodeToString(a.id)
				wire := marshal(t, map[string]any{"id": id, "rawId": id, "type": "public-key", "response": map[string]string{"clientDataJSON": enc.EncodeToString(clientData), "authenticatorData": enc.EncodeToString(raw), "signature": enc.EncodeToString(sig)}})
				return a.s.FinishAuthentication(t.Context(), c.ID, "browser", "alice", wire)
			}
			if _, err := assertion(1, true); !errors.Is(err, passkey.ErrInvalid) {
				t.Fatal("invalid signature", err)
			}
			if v, err := assertion(1, false); err != nil || v.Credential.Counter != 1 || v.Credential.LastUsedAt == nil || !v.UserVerified {
				t.Fatal("verification", err)
			}
			if _, err := assertion(1, false); !errors.Is(err, passkey.ErrSignCount) {
				t.Fatal("repeated counter", err)
			}
		})
	}
}
