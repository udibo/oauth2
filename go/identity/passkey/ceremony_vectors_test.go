package passkey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

type ceremonyVector struct {
	Name         string `json:"name"`
	Source       string `json:"source"`
	Ceremony     string `json:"ceremony"`
	RelyingParty struct {
		ID      string   `json:"id"`
		Origins []string `json:"origins"`
	} `json:"relying_party"`
	UserVerification string `json:"user_verification"`
	Challenge        struct {
		Challenge string  `json:"challenge"`
		Ceremony  string  `json:"ceremony"`
		UserID    *string `json:"user_id"`
	} `json:"challenge"`
	UserID *string `json:"user_id"`
	Stored *struct {
		CredentialID string `json:"credential_id"`
		UserID       string `json:"user_id"`
		RPID         string `json:"rp_id"`
		PublicKey    string `json:"public_key"`
		SignCount    uint32 `json:"sign_count"`
		MultiDevice  bool   `json:"multi_device"`
	} `json:"stored"`
	Response json.RawMessage `json:"response"`
	Expected map[string]any  `json:"expected"`
}

func failureReason(err error) string {
	switch {
	case errors.Is(err, ErrExpired):
		return "expired_challenge"
	case errors.Is(err, ErrDuplicate):
		return "duplicate"
	case errors.Is(err, ErrUnknown):
		return "unknown_passkey"
	case errors.Is(err, ErrSignCount):
		return "sign_count"
	case errors.Is(err, ErrReplay):
		return "replayed"
	case errors.Is(err, ErrLimit):
		return "limit_reached"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	}
	return "error: " + err.Error()
}

func replayCeremony(t *testing.T, c ceremonyVector) map[string]any {
	t.Helper()
	ctx := context.Background()
	now := func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	store, err := NewMemoryStore(now)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{RPID: c.RelyingParty.ID, Name: "Vectors", Origins: c.RelyingParty.Origins, Store: store, Challenges: store, Clock: now, UserVerification: UserVerification(c.UserVerification)})
	if err != nil {
		return map[string]any{"configuration_refused": true}
	}
	challenge := Challenge{Value: c.Challenge.Challenge, Kind: c.Challenge.Ceremony, RPID: c.RelyingParty.ID, Session: "vector-session", ExpiresAt: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}
	if c.Challenge.UserID != nil {
		challenge.UserID = *c.Challenge.UserID
	}
	if err := store.Put(ctx, "vector-ceremony", challenge); err != nil {
		t.Fatal(err)
	}
	if c.Ceremony == "registration" {
		var reply RegistrationResponse
		if err := json.Unmarshal(c.Response, &reply); err != nil {
			t.Fatal(err)
		}
		v, err := s.FinishRegistration(ctx, "vector-ceremony", "vector-session", *c.UserID, "", reply)
		if err != nil {
			return map[string]any{"registered": false, "reason": failureReason(err)}
		}
		transports := []any{}
		for _, transport := range v.Credential.Transports {
			transports = append(transports, transport)
		}
		return map[string]any{"registered": true, "credential_id": v.CredentialID, "public_key": base64.RawURLEncoding.EncodeToString(v.Credential.PublicKey), "sign_count": float64(v.Credential.Counter), "multi_device": v.Credential.MultiDevice, "backed_up": v.Credential.BackedUp, "user_verified": v.UserVerified, "transports": transports}
	}
	key, err := base64.RawURLEncoding.DecodeString(c.Stored.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Add(ctx, Credential{ID: c.Stored.CredentialID, UserID: c.Stored.UserID, RPID: c.Stored.RPID, PublicKey: key, Counter: c.Stored.SignCount, AAGUID: "00000000-0000-0000-0000-000000000000", Name: "Passkey", MultiDevice: c.Stored.MultiDevice, CreatedAt: time.Unix(0, 0)}, 25); err != nil {
		t.Fatal(err)
	}
	v, err := s.FinishAuthentication(ctx, "vector-ceremony", "vector-session", "", c.Response)
	if err != nil {
		return map[string]any{"valid": false, "reason": failureReason(err)}
	}
	return map[string]any{"valid": true, "user_id": v.UserID, "sign_count": float64(v.Credential.Counter), "user_verified": v.UserVerified, "backed_up": v.Credential.BackedUp}
}

func ceremonyVectors(t *testing.T) []ceremonyVector {
	var file struct {
		Description string            `json:"description"`
		Sources     map[string]string `json:"sources"`
		Cases       []ceremonyVector  `json:"cases"`
	}
	testvectors.Load(t, "../../../conformance/vectors", "passkey-ceremonies", &file)
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	return file.Cases
}

func checkCeremonyVector(t *testing.T, c ceremonyVector) {
	got := replayCeremony(t, c)
	for key, want := range c.Expected {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %#v, want %#v (answer %v)", key, got[key], want, got)
		}
	}
}

func TestCeremonyVectors(t *testing.T) {
	for _, c := range ceremonyVectors(t) {
		t.Run(c.Name, func(t *testing.T) { checkCeremonyVector(t, c) })
	}
}

func replayNamedVectors(names []string) func(*testing.T) {
	return func(t *testing.T) {
		cases := ceremonyVectors(t)
		for _, name := range names {
			i := slices.IndexFunc(cases, func(c ceremonyVector) bool { return c.Name == name })
			if i < 0 {
				t.Errorf("no ceremony vector %s", name)
				continue
			}
			t.Run(name, func(t *testing.T) { checkCeremonyVector(t, cases[i]) })
		}
	}
}

// ReplayNamedVectors lets the spec test in passkey_test replay the vectors a rule names.
var ReplayNamedVectors = replayNamedVectors
