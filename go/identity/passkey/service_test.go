package passkey_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go/internal/testvectors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity/passkey"
)

const rp = "example.org"
const origin = "https://example.org"

var enc = base64.RawURLEncoding

type authenticator struct {
	s                 *passkey.Service
	store             *passkey.MemoryStore
	id                []byte
	priv              ed25519.PrivateKey
	now               *time.Time
	registrationFlags byte
	frame             map[string]any
}

func setup(t *testing.T) *authenticator {
	t.Helper()
	now := time.Unix(1234567, 0)
	clock := func() time.Time { return now }
	store, err := passkey.NewMemoryStore(clock)
	if err != nil {
		t.Fatal(err)
	}
	s, err := passkey.New(passkey.Options{RPID: rp, Name: "Example", Origins: []string{origin}, Clock: clock, Store: store, Challenges: store})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{s: s, store: store, id: []byte("credential"), priv: priv, now: &now, registrationFlags: 0x49}
}
func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func toCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func data(flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rp))
	out := append([]byte(nil), h[:]...)
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, count)
}
func (a *authenticator) ceremonyData(t *testing.T, kind string, c *passkey.Ceremony, site string) []byte {
	fields := map[string]any{"type": kind, "challenge": c.Options["challenge"], "origin": site}
	for k, v := range a.frame {
		fields[k] = v
	}
	return marshal(t, fields)
}
func (a *authenticator) register(t *testing.T, stmt any) (*passkey.Verification, error) {
	t.Helper()
	pub := a.priv.Public().(ed25519.PublicKey)
	return a.registerKey(t, toCBOR(t, map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)}), stmt)
}
func (a *authenticator) registerKey(t *testing.T, key []byte, stmt any) (*passkey.Verification, error) {
	t.Helper()
	u := passkey.User{ID: "alice", Name: "Alice"}
	c, err := a.s.BeginRegistration(t.Context(), "browser", u)
	if err != nil {
		t.Fatal(err)
	}
	raw := data(a.registrationFlags, 0)
	raw = append(raw, make([]byte, 16)...)
	raw = binary.BigEndian.AppendUint16(raw, uint16(len(a.id)))
	raw = append(raw, a.id...)
	raw = append(raw, key...)
	id := enc.EncodeToString(a.id)
	response := passkey.RegistrationResponse{ID: id, RawID: id, Type: "public-key"}
	response.Response.ClientData = enc.EncodeToString(a.ceremonyData(t, "webauthn.create", c, origin))
	response.Response.Attestation = enc.EncodeToString(toCBOR(t, map[string]any{"fmt": "unrequested-format", "attStmt": stmt, "authData": raw}))
	return a.s.FinishRegistration(t.Context(), c.ID, "browser", u.ID, "key", response)
}
func (a *authenticator) assertion(t *testing.T, c *passkey.Ceremony, flags byte, step uint32, site string, valid bool) []byte {
	raw := data(flags, step)
	clientData := a.ceremonyData(t, "webauthn.get", c, site)
	hash := sha256.Sum256(clientData)
	signature := ed25519.Sign(a.priv, append(bytes.Clone(raw), hash[:]...))
	if !valid {
		signature[0] ^= 1
	}
	id := enc.EncodeToString(a.id)
	return marshal(t, map[string]any{"id": id, "rawId": id, "type": "public-key", "response": map[string]string{"clientDataJSON": enc.EncodeToString(clientData), "authenticatorData": enc.EncodeToString(raw), "signature": enc.EncodeToString(signature), "userHandle": enc.EncodeToString([]byte("alice"))}})
}
func TestCeremonyValidation(t *testing.T) {
	a := setup(t)
	if _, err := a.register(t, "invalid"); !errors.Is(err, passkey.ErrInvalid) {
		t.Fatal("accepted non-map attestation statement", err)
	}
	if v, err := a.register(t, map[string]any{"ignored": true}); err != nil || v.UserID != "alice" {
		t.Fatal("unrequested attestation was not ignored", err)
	}
	for _, tc := range []struct {
		name, session, user, site string
		flags                     byte
		count                     uint32
		signature, success        bool
	}{
		{"valid", "browser", "alice", origin, 0x0d, 1, true, true},
		{"repeated counter", "browser", "alice", origin, 0x0d, 1, true, false},
		{"changed eligibility", "browser", "alice", origin, 0x05, 2, true, false},
		{"no presence", "browser", "alice", origin, 0x0c, 2, true, false},
		{"wrong origin", "browser", "alice", "https://other.example", 0x0d, 2, true, false},
		{"wrong session", "other", "alice", origin, 0x0d, 2, true, false},
		{"wrong account", "browser", "bob", origin, 0x0d, 2, true, false},
		{"bad signature", "browser", "alice", origin, 0x0d, 2, false, false},
		{"backup state changed", "browser", "alice", origin, 0x19, 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := a.s.BeginAuthentication(t.Context(), "browser", "alice")
			if err != nil {
				t.Fatal(err)
			}
			reply := a.assertion(t, c, tc.flags, tc.count, tc.site, tc.signature)
			v, err := a.s.FinishAuthentication(t.Context(), c.ID, tc.session, tc.user, reply)
			if (err == nil) != tc.success || (v != nil) != tc.success {
				t.Fatalf("verification result %v, %v", v, err)
			}
			if _, err = a.s.FinishAuthentication(t.Context(), c.ID, "browser", "alice", reply); !errors.Is(err, passkey.ErrExpired) {
				t.Fatal("challenge survived finish")
			}
		})
	}
	c, err := a.s.BeginAuthentication(t.Context(), "browser", "")
	if err != nil {
		t.Fatal(err)
	}
	*a.now = a.now.Add(5 * time.Minute)
	if _, err = a.s.FinishAuthentication(t.Context(), c.ID, "browser", "", a.assertion(t, c, 0x09, 3, origin, true)); !errors.Is(err, passkey.ErrExpired) {
		t.Fatal("challenge accepted at expiry")
	}
}
func TestAuthenticatorDataVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name     string
			Data     string `json:"authenticator_data"`
			Expected map[string]struct {
				Key     string `json:"credential_public_key"`
				Refused bool
			}
		}
	}
	testvectors.Load(t, "../../../conformance/vectors", "passkey-authenticator-data", &vectors)
	for _, v := range vectors.Cases {
		t.Run(v.Name, func(t *testing.T) {
			expected, ok := v.Expected["rust"]
			if !ok {
				t.Fatal("missing strict parser expectation")
			}
			raw, err := hex.DecodeString(v.Data)
			if err != nil {
				t.Fatal(err)
			}
			var d protocol.AuthenticatorData
			err = d.Unmarshal(raw)
			if (err != nil) != expected.Refused || err == nil && hex.EncodeToString(d.AttData.CredentialPublicKey) != expected.Key {
				t.Fatal("wrong authenticator data result", err)
			}
		})
	}
}
func TestHandlerRequiresOriginAndSession(t *testing.T) {
	a := setup(t)
	calls := 0
	h, err := a.s.Handler(passkey.HandlerOptions{Session: func(_ context.Context, _ *http.Request, _ bool) (passkey.BrowserSession, error) {
		calls++
		return passkey.BrowserSession{}, nil
	}, Authenticated: func(http.ResponseWriter, *http.Request, passkey.Verification) { t.Fatal("unexpected authentication") }})
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"https://other.example", origin} {
		r := httptest.NewRequest("POST", "/register/start", bytes.NewBufferString("{}"))
		r.Header.Set("Origin", site)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if site == origin && w.Code != 401 || site != origin && w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if calls != 1 {
		t.Fatal("untrusted request reached host session")
	}
}

func TestSharedPasskeyStores(t *testing.T) {
	contracttest.Passkeys(t, func(t *testing.T) (passkey.Store, passkey.ChallengeStore, func() time.Time) {
		clock := func() time.Time { return time.Unix(1000, 0) }
		s, err := passkey.NewMemoryStore(clock)
		if err != nil {
			t.Fatal(err)
		}
		return s, s, clock
	})
}

func TestAssertionUserHandle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		handle any
		want   bool
	}{
		{"omitted", nil, true}, {"null", nil, false}, {"empty", "", true},
		{"registered owner", enc.EncodeToString([]byte("alice")), true},
		{"another owner", enc.EncodeToString([]byte("other")), false},
		{"padded", "YWxpY2U=", false}, {"not a string", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := setup(t)
			if _, err := a.register(t, map[string]any{}); err != nil {
				t.Fatal(err)
			}
			c, err := a.s.BeginAuthentication(t.Context(), "browser", "")
			if err != nil {
				t.Fatal(err)
			}
			var assertion map[string]json.RawMessage
			if err := json.Unmarshal(a.assertion(t, c, 0x09, 1, origin, true), &assertion); err != nil {
				t.Fatal(err)
			}
			var response map[string]json.RawMessage
			if err := json.Unmarshal(assertion["response"], &response); err != nil {
				t.Fatal(err)
			}
			if tc.name == "omitted" {
				delete(response, "userHandle")
			} else {
				response["userHandle"] = marshal(t, tc.handle)
			}
			assertion["response"] = marshal(t, response)
			result, err := a.s.FinishAuthentication(t.Context(), c.ID, "browser", "", marshal(t, assertion))
			if tc.want {
				if err != nil || result == nil || result.UserID != "alice" {
					t.Fatal("valid assertion refused", err)
				}
			} else if result != nil || !errors.Is(err, passkey.ErrInvalid) {
				t.Fatal("invalid handle accepted", err)
			}
		})
	}
}

func TestVerificationPolicyAndEmbeddedCeremonies(t *testing.T) {
	const top = "https://parent.example"
	for _, tc := range []struct {
		name           string
		mode           passkey.UserVerification
		topOrigins     []string
		frame          map[string]any
		verified, want bool
	}{
		{"preferred accepts presence", "", nil, nil, false, true},
		{"required rejects presence alone", passkey.VerificationRequired, nil, nil, false, false},
		{"required accepts verification", passkey.VerificationRequired, nil, nil, true, true},
		{"default refuses frame", "", nil, map[string]any{"crossOrigin": true, "topOrigin": top}, true, false},
		{"allowed frame", passkey.VerificationRequired, []string{top}, map[string]any{"crossOrigin": true, "topOrigin": top}, true, true},
		{"frame without top", "", []string{top}, map[string]any{"crossOrigin": true}, true, false},
		{"top without crossOrigin", "", []string{top}, map[string]any{"topOrigin": top}, true, false},
		{"top must match exactly", "", []string{top}, map[string]any{"crossOrigin": true, "topOrigin": "https://PARENT.example"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := setup(t)
			// Seed a same-origin credential to test authentication even when the
			// policy refuses this case's registration.
			if _, err := a.register(t, map[string]any{}); err != nil {
				t.Fatal(err)
			}
			opts := passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store, Origins: []string{origin}, TopOrigins: tc.topOrigins, UserVerification: tc.mode}
			s, err := passkey.New(opts)
			if err != nil {
				t.Fatal(err)
			}
			a.s = s
			wantMode := string(tc.mode)
			if wantMode == "" {
				wantMode = "preferred"
			}
			create, err := s.BeginRegistration(t.Context(), "browser", passkey.User{ID: "alice", Name: "Alice"})
			if err != nil {
				t.Fatal(err)
			}
			if got := create.Options["authenticatorSelection"].(map[string]any)["userVerification"]; got != wantMode {
				t.Fatal("registration mode", got)
			}
			a.frame = tc.frame
			oldID := a.id
			a.id = []byte("second credential")
			if tc.verified {
				a.registrationFlags |= 0x04
			}
			reg, err := a.register(t, map[string]any{})
			if tc.want {
				if err != nil || reg == nil || reg.UserVerified != tc.verified {
					t.Fatal("registration", err)
				}
			} else if !errors.Is(err, passkey.ErrInvalid) {
				t.Fatal("registration accepted", err)
			}
			a.id = oldID
			get, err := s.BeginAuthentication(t.Context(), "browser", "alice")
			if err != nil {
				t.Fatal(err)
			}
			if got := get.Options["userVerification"]; got != wantMode {
				t.Fatal("authentication mode", got)
			}
			flags := byte(0x09)
			if tc.verified {
				flags |= 0x04
			}
			raw := a.assertion(t, get, flags, 1, origin, true)
			v, err := s.FinishAuthentication(t.Context(), get.ID, "browser", "alice", raw)
			if tc.want {
				if err != nil || v == nil || v.UserVerified != tc.verified {
					t.Fatal("authentication", err)
				}
			} else if !errors.Is(err, passkey.ErrInvalid) {
				t.Fatal("authentication accepted", err)
			}
		})
	}
}
func TestRelyingPartyOriginsAreHTTPSOnTheRPIDOrASubdomain(t *testing.T) {
	a := setup(t)
	opts := passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store}
	for _, raw := range []string{"http://" + rp, "https://" + rp + ".evil.test", "https://evil" + rp, "https://" + rp + "/", "HTTPS://" + rp, "https://" + strings.ToUpper(rp), "https://" + rp + ":443", "https://" + rp + ":99999", "http://localhost:3000"} {
		opts.Origins = []string{origin, raw}
		if _, err := passkey.New(opts); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, tc := range []struct {
		id      string
		origins []string
	}{
		{"example.com", []string{"https://login.example.com", "https://example.com:8443"}},
		{"localhost", []string{"http://localhost:3000", "https://localhost"}},
		{"app.localhost", []string{"http://app.localhost:3000"}},
	} {
		opts.RPID, opts.Origins = tc.id, tc.origins
		if _, err := passkey.New(opts); err != nil {
			t.Errorf("refused %v under %s: %v", tc.origins, tc.id, err)
		}
	}
	opts.RPID, opts.Origins = rp, []string{origin}
	for _, raw := range []string{"http://login.shop.example", "https://login.shop.example/", "https://login.shop.example:443", "login.shop.example"} {
		opts.RelatedOrigins = []string{raw}
		if _, err := passkey.New(opts); err == nil {
			t.Errorf("accepted related origin %s", raw)
		}
	}
	opts.RelatedOrigins = []string{"https://login.shop.example", "http://shop.localhost:3000"}
	if _, err := passkey.New(opts); err != nil {
		t.Errorf("refused related origins: %v", err)
	}
}

func TestRejectInvalidPasskeyVerificationOptions(t *testing.T) {
	a := setup(t)
	opts := passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store, Origins: []string{origin}}
	for _, raw := range []string{"https://parent.example/", "https://Parent.example", "file://parent.example", "https://parent.example:443", "http://127.1", "https://parent.example?query", "https://parent.example:99999"} {
		opts.TopOrigins = []string{raw}
		if _, err := passkey.New(opts); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	opts.TopOrigins = nil
	opts.UserVerification = "discouraged"
	if _, err := passkey.New(opts); err == nil {
		t.Fatal("accepted unsupported user verification")
	}
}
