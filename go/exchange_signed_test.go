package oauth2

import (
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go/internal/testvectors"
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
				if err := (TokenExchangeGrant{}).validateSubjectJWT(s, raw, subject, actor); (err == nil) != tc.ok {
					t.Fatal(tc, err)
				}
			}
		})
	}
}

func TestSubjectExpiry(t *testing.T) {
	key, err := GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	s := ServerServices{Clock: func() time.Time { return time.Unix(1000, 0) }, issuer: "https://issuer.example", signingKeys: keys}
	actor := &Actor{ClientID: "client", Subject: "client"}
	subject := &Token{AccessTokenRequest: AccessTokenRequest{GrantSubject: GrantSubject{Client: exchangeModel("client"), User: exchangeModel("user")}}}
	subject.Claims = map[string]json.RawMessage{"exp": json.RawMessage("4102444800")}
	var vector struct {
		Cases []struct {
			Name, Allow string
			Blank       bool
			Claims      map[string]any
			Accepted    bool
		}
	}
	testvectors.Load(t, "../conformance/vectors", "subject-expiry", &vector)
	for _, tc := range vector.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			tc.Claims["client_id"], tc.Claims["sub"] = "client", "user"
			raw, err := keys.SignJWT("ES256", "at+jwt", tc.Claims)
			if err != nil {
				t.Fatal(err)
			}
			grant := TokenExchangeGrant{AllowMissingSubjectExpiryForIssuer: tc.Allow}
			// Exercise the expiry rule without an unrelated issuer mismatch.
			services := s
			if tc.Blank {
				services.issuer = tc.Allow
			}
			err = grant.validateSubjectJWT(services, raw, subject, actor)
			if (err == nil) != tc.Accepted || err != nil && ProtocolError(err).Code() != "invalid_request" {
				t.Fatalf("accepted = %t, want %t: %v", err == nil, tc.Accepted, err)
			}
			if _, present := tc.Claims["exp"]; !present && tc.Accepted {
				if claims, err := VerifyJWT(raw, key.Public(), JWTVerificationOptions{Clock: s.Clock}); err != nil || claims != nil {
					t.Fatal("the issuer exception must not apply to general JWT verification")
				}
			}
		})
	}
}
