package oauth2_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/udibo/oauth2/go/oauthcrypto"
)

func TestCryptoVectors(t *testing.T) {
	t.Run("seal", func(t *testing.T) {
		var v struct {
			Secret, Info string
			Open         []struct {
				Name, Sealed string
				Plaintext    *string
			}
		}
		fixture(t, "seal", &v)
		key, err := oauthcrypto.DeriveSealKey([]byte(v.Secret), v.Info)
		if err != nil {
			t.Fatal(err)
		}
		for i, row := range v.Open {
			got, err := key.Open(row.Sealed)
			if row.Plaintext == nil {
				if err == nil {
					t.Errorf("row %d: accepted invalid sealed value", i)
				}
				continue
			}
			if err != nil || string(got) != *row.Plaintext {
				t.Errorf("row %d: incorrect plaintext (%v)", i, err)
			}
			sealed := key.Seal([]byte(*row.Plaintext))
			got, err = key.Open(sealed)
			if err != nil || string(got) != *row.Plaintext {
				t.Errorf("row %d: round trip failed (%v)", i, err)
			}
		}
	})
	t.Run("pbkdf2", func(t *testing.T) {
		var v struct {
			Cases []struct {
				Password, Salt, Hash string
				Iterations           int
			}
		}
		fixture(t, "pbkdf2", &v)
		for i, row := range v.Cases {
			got, err := oauthcrypto.PasswordHash(row.Password, row.Salt, row.Iterations)
			if err != nil || hex.EncodeToString(got) != row.Hash {
				t.Errorf("row %d: incorrect password hash (%v)", i, err)
			}
		}
	})
	t.Run("jwk-thumbprint", func(t *testing.T) {
		var v struct {
			Cases []struct {
				Name, Thumbprint string
				JWK              json.RawMessage
				Error            bool
			}
		}
		fixture(t, "jwk-thumbprint", &v)
		for _, row := range v.Cases {
			got, err := oauthcrypto.JWKThumbprint(row.JWK)
			if (err != nil) != row.Error || got != row.Thumbprint {
				t.Errorf("%s: got %q, %v", row.Name, got, err)
			}
		}
	})
}
