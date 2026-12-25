package passkey_test

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/udibo/oauth2/go/identity/passkey"
	"github.com/udibo/oauth2/go/internal/testvectors"
)

var algorithmNames = map[passkey.Algorithm]string{passkey.EdDSA: "EdDSA", passkey.ES256: "ES256", passkey.RS256: "RS256", passkey.MLDSA44: "ML-DSA-44", passkey.MLDSA65: "ML-DSA-65", passkey.MLDSA87: "ML-DSA-87"}

func TestPasskeySpec(t *testing.T) {
	var spec struct {
		Algorithms struct {
			Default []string
			OptIn   []string `yaml:"opt_in"`
		}
		Defaults []struct {
			Name  string
			Value any
		}
		Rules []struct {
			ID      string
			Vectors []string
		}
	}
	testvectors.LoadSpec(t, "../../../spec", "passkeys.yaml", &spec)

	t.Run("algorithms", func(t *testing.T) {
		var defaults []string
		for _, a := range passkey.DefaultAlgorithms() {
			defaults = append(defaults, algorithmNames[a])
		}
		if !slices.Equal(defaults, spec.Algorithms.Default) {
			t.Fatal(defaults, spec.Algorithms.Default)
		}
		for _, name := range spec.Algorithms.OptIn {
			if !slices.Contains(slices.Collect(maps.Values(algorithmNames)), name) {
				t.Fatal("no opt-in algorithm", name)
			}
		}
	})

	got := map[string]string{}
	a := setup(t)
	reg, err := a.s.BeginRegistration(t.Context(), "browser", passkey.User{ID: "alice", Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	selection, _ := reg.Options["authenticatorSelection"].(map[string]any)
	got["challenge_ttl"] = fmt.Sprint(reg.Options["timeout"].(int64) / 1000)
	got["resident_key"] = fmt.Sprint(selection["residentKey"])
	got["registration_user_verification"] = fmt.Sprint(selection["userVerification"])
	got["attestation"] = fmt.Sprint(reg.Options["attestation"])
	auth, err := a.s.BeginAuthentication(t.Context(), "browser", "")
	if err != nil {
		t.Fatal(err)
	}
	got["authentication_user_verification"] = fmt.Sprint(auth.Options["userVerification"])
	got["max_user_handle_bytes"] = largestUserHandle(t, a)
	got["max_name_length"], got["max_passkeys_per_user"] = nameAndLimit(t)
	for _, d := range spec.Defaults {
		if got[d.Name] != fmt.Sprint(d.Value) {
			t.Errorf("%s: Go %q, spec %v", d.Name, got[d.Name], d.Value)
		}
		delete(got, d.Name)
	}
	if len(got) != 0 {
		t.Error("probed defaults the spec does not list", got)
	}

	probes := map[string]func(*testing.T){
		"backup-eligibility-unchanged":    TestCeremonyValidation,
		"unrequested-attestation-ignored": TestCeremonyValidation,
		"rsa-key-size":                    probeRSAKeySize,
		"relying-party-origins":           TestRelyingPartyOriginsAreHTTPSOnTheRPIDOrASubdomain,
		"cross-origin-refused":            TestVerificationPolicyAndEmbeddedCeremonies,
		"user-verification-required":      TestVerificationPolicyAndEmbeddedCeremonies,
	}
	for _, r := range spec.Rules {
		probe, ok := probes[r.ID]
		if !ok && len(r.Vectors) > 0 {
			probe, ok = passkey.ReplayNamedVectors(r.Vectors), true
		}
		if !ok {
			t.Errorf("no Go probe for rule %s", r.ID)
			continue
		}
		delete(probes, r.ID)
		t.Run(r.ID, probe)
	}
	if len(probes) != 0 {
		t.Error("probes for rules the spec no longer lists", probes)
	}
}

func largestUserHandle(t *testing.T, a *authenticator) string {
	for size := 1; size <= 256; size++ {
		if _, err := a.s.BeginRegistration(t.Context(), "browser", passkey.User{ID: strings.Repeat("é", size/2) + strings.Repeat("a", size%2), Name: "A"}); err != nil {
			return fmt.Sprint(size - 1)
		}
	}
	return "unbounded"
}

func nameAndLimit(t *testing.T) (string, string) {
	a := setup(t)
	long := strings.Repeat("ü", 70)
	key := toCBOR(t, map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(a.priv.Public().(ed25519.PublicKey))})
	var nameLength string
	for i := 0; ; i++ {
		a.id = fmt.Appendf(nil, "credential-%d", i)
		v, err := a.registerAs(t, " "+long+" ", key, map[string]any{})
		if err != nil {
			if !errors.Is(err, passkey.ErrLimit) {
				t.Fatal(err)
			}
			return nameLength, fmt.Sprint(i)
		}
		if i == 0 {
			nameLength = fmt.Sprint(utf8.RuneCountInString(v.Credential.Name))
			if !strings.HasPrefix(long, v.Credential.Name) {
				t.Fatal("name not trimmed and cut", v.Credential.Name)
			}
		}
		if i > 1000 {
			return nameLength, "unbounded"
		}
	}
}

func probeRSAKeySize(t *testing.T) {
	for _, bits := range []int{2047, 8193} {
		a := setup(t)
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1)).Bytes()
		key := toCBOR(t, map[int]any{1: 3, 3: -257, -1: append([]byte{0}, n...), -2: []byte{1, 0, 1}})
		if _, err := a.registerKey(t, key, map[string]any{}); !errors.Is(err, passkey.ErrInvalid) {
			t.Errorf("registered a %d-bit RSA key: %v", bits, err)
		}
	}
}
