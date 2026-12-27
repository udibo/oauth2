package oauth2

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestLogoutTokenClaims(t *testing.T) {
	client := &DirectClient{options: DirectClientOptions{Issuer: "https://issuer.example", ClientID: "rp", Clock: func() time.Time { return time.Unix(200, 900000000) }}}
	for _, test := range []struct {
		name, key string
		value     any
		valid     bool
	}{
		{"valid", "", nil, true}, {"additional audience", "aud", []string{"other", "rp"}, true},
		{"expired at equality", "exp", 80, false}, {"missing expiry", "exp", nil, false},
		{"future issuance", "iat", 321, false}, {"future validity", "nbf", 321, false},
		{"nonce present even as null", "nonce", nil, false}, {"missing JWT ID", "jti", "", false},
		{"empty SID with valid subject", "sid", "", false},
		{"placeholder SID with valid subject", "sid", SecretPlaceholder, false},
		{"null SID with valid subject", "sid", nil, false}, {"foreign issuer", "iss", "https://other.example", false},
		{"missing event", "events", map[string]any{}, false}, {"null event value", "events", map[string]any{logoutEvent: nil}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := map[string]any{"iss": client.Issuer(), "aud": "rp", "sub": "subject", "sid": "sid", "iat": 199, "exp": 201, "jti": "id", "events": map[string]any{logoutEvent: map[string]any{}}}
			if test.key != "" {
				claims[test.key] = test.value
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			sub, err := client.logoutSubject(payload)
			if test.valid {
				if err != nil || sub.SID == nil || !sub.SID.EqualString("sid") || sub.Subject != "subject" {
					t.Fatal(sub, err)
				}
			} else if !errors.Is(err, ErrInvalidLogoutToken) || sub.SID != nil || sub.Subject != "" {
				t.Fatal("invalid claims returned a logout subject", sub, err)
			}
		})
	}
}
