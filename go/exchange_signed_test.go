package oauth2

import (
	jose "github.com/go-jose/go-jose/v4"
	"testing"
	"time"
)

type exchangeModel string

func (id exchangeModel) ClientID() string { return string(id) }
func (id exchangeModel) UserID() string   { return string(id) }

func TestSignedExchangeDuringRotation(t *testing.T) {
	current, err := GenerateSigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range SigningAlgorithms() {
		t.Run(alg, func(t *testing.T) {
			previous, err := GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := NewSigningKeys(previous)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := NewRotatingSigningKeys([]jose.JSONWebKey{current}, []jose.JSONWebKey{previous.Public()})
			if err != nil {
				t.Fatal(err)
			}
			s := ServerServices{Clock: func() time.Time { return time.Unix(1000, 0) }, issuer: "https://issuer.example", signingKeys: verifier}
			subject := &Token{AccessTokenRequest: AccessTokenRequest{GrantSubject: GrantSubject{Client: exchangeModel("client"), User: exchangeModel("user")}}}
			actor := &Actor{ClientID: "client", Subject: "client"}
			cases := []struct {
				typ, actor, sub string
				exp             int
				ok              bool
			}{
				{"at+jwt", "client", "user", 1001, true}, {"application/at+jwt", "client", "user", 1001, true},
				{"JWT", "client", "user", 1001, false}, {"at+jwt", "client", "user", 1000, false},
				{"at+jwt", "other", "user", 1001, false}, {"at+jwt", "client", "other", 1001, false},
			}
			for _, tc := range cases {
				raw, err := signer.SignJWT(alg, tc.typ, map[string]any{"iss": s.issuer, "sub": tc.sub, "client_id": "client", "exp": tc.exp, "may_act": map[string]string{"sub": tc.actor}})
				if err != nil {
					t.Fatal(err)
				}
				if err := validateSubjectJWT(s, raw, subject, actor); (err == nil) != tc.ok {
					t.Fatal(tc, err)
				}
			}
		})
	}
}
