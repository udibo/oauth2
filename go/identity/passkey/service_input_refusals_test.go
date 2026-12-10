package passkey_test

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity/passkey"
)

func TestNewRefusesIncompleteOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1, 0) }
	store, err := passkey.NewMemoryStore(clock)
	if err != nil {
		t.Fatal(err)
	}
	full := passkey.Options{RPID: rp, Name: "Example", Origins: []string{origin}, Clock: clock, Store: store, Challenges: store}
	for name, change := range map[string]func(*passkey.Options){
		"no relying party": func(o *passkey.Options) { o.RPID = "" },
		"no name":          func(o *passkey.Options) { o.Name = "" },
		"no origins":       func(o *passkey.Options) { o.Origins = nil },
		"no clock":         func(o *passkey.Options) { o.Clock = nil },
		"no store":         func(o *passkey.Options) { o.Store = nil },
		"no challenges":    func(o *passkey.Options) { o.Challenges = nil },
		"sub-ms ttl":       func(o *passkey.Options) { o.TTL = time.Microsecond },
		"negative limit":   func(o *passkey.Options) { o.Limit = -1 },
	} {
		o := full
		change(&o)
		if _, err := passkey.New(o); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err := passkey.New(full); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationRefusesMalformedReplies(t *testing.T) {
	a := setup(t)
	if _, err := a.s.BeginRegistration(t.Context(), "", passkey.User{ID: "alice", Name: "Alice"}); err == nil {
		t.Fatal("ceremony started without a host session")
	}
	pub := a.priv.Public().(ed25519.PublicKey)
	key := toCBOR(t, map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
	build := func(c *passkey.Ceremony, credential []byte) passkey.RegistrationResponse {
		raw := data(a.registrationFlags, 0)
		raw = append(raw, make([]byte, 16)...)
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(credential)))
		raw = append(raw, credential...)
		raw = append(raw, key...)
		id := enc.EncodeToString(a.id)
		r := passkey.RegistrationResponse{ID: id, RawID: id, Type: "public-key"}
		r.Response.ClientData = enc.EncodeToString(a.ceremonyData(t, "webauthn.create", c, origin))
		r.Response.Attestation = enc.EncodeToString(toCBOR(t, map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": raw}))
		return r
	}
	u := passkey.User{ID: "alice", Name: "Alice"}
	for name, mutate := range map[string]func(*passkey.Ceremony) passkey.RegistrationResponse{
		"wrong type": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			r := build(c, a.id)
			r.Type = "password"
			return r
		},
		"rawId differs": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			r := build(c, a.id)
			r.RawID = enc.EncodeToString([]byte("other"))
			return r
		},
		"oversized id": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			r := build(c, a.id)
			r.ID = strings.Repeat("A", 1401)
			r.RawID = r.ID
			return r
		},
		"client data not base64url": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			r := build(c, a.id)
			r.Response.ClientData = "not base64!"
			return r
		},
		"attestation not base64url": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			r := build(c, a.id)
			r.Response.Attestation = "not base64!"
			return r
		},
		"credential id differs from authenticator data": func(c *passkey.Ceremony) passkey.RegistrationResponse {
			return build(c, []byte("another-credential"))
		},
	} {
		c, err := a.s.BeginRegistration(t.Context(), "browser", u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.s.FinishRegistration(t.Context(), c.ID, "browser", u.ID, "key", mutate(c)); !errors.Is(err, passkey.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuthenticationRefusesOversizedReplies(t *testing.T) {
	a := setup(t)
	if _, err := a.register(t, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	c, err := a.s.BeginAuthentication(t.Context(), "browser", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.s.FinishAuthentication(t.Context(), c.ID, "browser", "alice", make([]byte, 131073)); !errors.Is(err, passkey.ErrInvalid) {
		t.Fatal(err)
	}
}
