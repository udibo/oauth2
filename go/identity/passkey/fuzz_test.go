package passkey_test

import (
	"testing"

	"github.com/udibo/oauth2/go/identity/passkey"
)

func FuzzRegistrationAttestation(f *testing.F) {
	f.Add([]byte{0xa0})
	f.Add([]byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e'})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, attestation []byte) {
		a := setup(t)
		u := passkey.User{ID: "alice", Name: "Alice"}
		c, err := a.s.BeginRegistration(t.Context(), "browser", u)
		if err != nil {
			t.Fatal(err)
		}
		id := enc.EncodeToString(a.id)
		response := passkey.RegistrationResponse{ID: id, RawID: id, Type: "public-key"}
		response.Response.ClientData = enc.EncodeToString(a.ceremonyData(t, "webauthn.create", c, origin))
		response.Response.Attestation = enc.EncodeToString(attestation)
		if v, err := a.s.FinishRegistration(t.Context(), c.ID, "browser", u.ID, "key", response); err == nil && v.UserID != "alice" {
			t.Fatalf("registered for another user: %+v", v)
		}
	})
}

func FuzzAuthenticationAssertion(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"id":"Y3JlZGVudGlhbA","rawId":"Y3JlZGVudGlhbA","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"","signature":"","userHandle":"YWxpY2U"}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, reply []byte) {
		a := setup(t)
		if _, err := a.register(t, map[string]any{}); err != nil {
			t.Fatal(err)
		}
		c, err := a.s.BeginAuthentication(t.Context(), "browser", "alice")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.s.FinishAuthentication(t.Context(), c.ID, "browser", "alice", reply); err == nil {
			t.Fatalf("accepted an assertion nobody signed: %q", reply)
		}
	})
}
