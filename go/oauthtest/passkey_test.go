package oauthtest_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity/passkey"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestPasskeyAuthenticator(t *testing.T) {
	for _, alg := range []passkey.Algorithm{passkey.ES256, passkey.EdDSA, passkey.MLDSA44, passkey.MLDSA65, passkey.MLDSA87} {
		t.Run(fmt.Sprint(alg), func(t *testing.T) {
			origin := "https://login.example.org"
			a, err := oauthtest.NewPasskeyAuthenticator(oauthtest.PasskeyAuthenticatorOptions{Origin: origin, Algorithms: []passkey.Algorithm{alg}, CountSignatures: true})
			if alg <= passkey.MLDSA44 && !slices.Contains(oauth2.SigningAlgorithms(), "ML-DSA-44") {
				if err == nil {
					t.Fatal("unsupported key accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			now := func() time.Time { return time.Unix(100, 0) }
			store, err := passkey.NewMemoryStore(now)
			if err != nil {
				t.Fatal(err)
			}
			s, err := passkey.New(passkey.Options{RPID: "example.org", Name: "test", Origins: []string{origin}, Clock: now, Store: store, Challenges: store, Algorithms: []passkey.Algorithm{alg}})
			if err != nil {
				t.Fatal(err)
			}
			c, err := s.BeginRegistration(t.Context(), "session", passkey.User{ID: "alice", Name: "Alice"})
			if err != nil {
				t.Fatal(err)
			}
			reply, err := a.RegisterWithOptions(t.Context(), c, oauthtest.RegistrationOptions{Origin: origin, Algorithm: alg, AttestationFormat: "none"})
			if err != nil {
				t.Fatal(err)
			}
			if v, err := s.FinishRegistration(t.Context(), c.ID, "session", "alice", "test", reply); err != nil || v == nil || !v.UserVerified {
				t.Fatal("registration", err)
			}
			for _, user := range []string{"alice", ""} {
				c, err = s.BeginAuthentication(t.Context(), "session", user)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := a.AuthenticateWithOptions(t.Context(), c, oauthtest.AssertionOptions{CredentialID: reply.ID, Origin: origin, UserVerified: new(true), Synced: new(true)})
				if err != nil {
					t.Fatal(err)
				}
				if v, err := s.FinishAuthentication(t.Context(), c.ID, "session", user, raw); err != nil || v.UserID != "alice" {
					t.Fatal("assertion", err)
				}
			}
			if creds := a.Credentials(); len(creds) != 1 || creds[0].Count != 2 || creds[0].Algorithm != alg {
				t.Fatal("credentials", creds)
			}
			c, err = s.BeginRegistration(t.Context(), "session", passkey.User{ID: "alice", Name: "Alice"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = a.Register(t.Context(), c); err == nil {
				t.Fatal("ignored excludeCredentials")
			}
			c.Options["rp"] = map[string]string{"id": "other.example"}
			if _, err = a.Register(t.Context(), c); err == nil {
				t.Fatal("accepted a different RP")
			}
		})
	}
}
