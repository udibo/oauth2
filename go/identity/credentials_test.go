package identity_test

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/internal/testvectors"
)

func vectors(t *testing.T, name string, dst any) {
	t.Helper()
	testvectors.Load(t, "../../conformance/vectors", name, dst)
}
func TestCredentialVectors(t *testing.T) {
	var totp struct {
		Cases []struct {
			Name, Algorithm, Code string
			Hex                   string `json:"secret_hex"`
			Base32                string `json:"secret_base32"`
			Digits                int
			Period                int `json:"period_seconds"`
			Time                  int64
		}
	}
	vectors(t, "totp", &totp)
	for _, v := range totp.Cases {
		t.Run(v.Name, func(t *testing.T) {
			var secret []byte
			var err error
			if v.Hex != "" {
				secret, err = hex.DecodeString(v.Hex)
			} else {
				secret, err = identity.DecodeTOTPSecret(v.Base32)
			}
			if err != nil {
				t.Fatal(err)
			}
			params := identity.TOTP{Algorithm: v.Algorithm, Digits: v.Digits, Period: time.Duration(v.Period) * time.Second}
			at := time.Unix(v.Time, 0)
			code, err := params.Code(secret, at)
			if err != nil || code != v.Code {
				t.Fatalf("code %q: %v", code, err)
			}
			step, ok, err := params.Match(secret, v.Code, at, 0)
			if err != nil || !ok || step != v.Time/int64(v.Period) {
				t.Fatal("expected matching counter", err)
			}
		})
	}
	var recovery struct {
		Alphabet         string
		Format           string
		NormalizedLength int `json:"normalized_length"`
		Cases            []struct{ Input, Hash, Normalized string }
	}
	vectors(t, "recovery-codes", &recovery)
	for _, v := range recovery.Cases {
		if identity.NormalizeRecoveryCode(v.Input) != v.Normalized || identity.RecoveryHash(v.Input) != v.Hash {
			t.Fatal("recovery code vector mismatch")
		}
	}
	re := regexp.MustCompile(recovery.Format)
	codes, err := identity.NewRecoveryCodes(10)
	if err != nil || len(codes) != 10 {
		t.Fatal("code generation failed", err)
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if !re.MatchString(code.Code.Expose()) || seen[code.Code.Expose()] || identity.RecoveryHash(code.Code.Expose()) != code.Hash {
			t.Fatal("invalid generated recovery code")
		}
		seen[code.Code.Expose()] = true
	}
	if identity.RecoveryCodeLength != recovery.NormalizedLength {
		t.Fatalf("RecoveryCodeLength %d", identity.RecoveryCodeLength)
	}
	drawn := map[rune]bool{}
	for range 200 {
		more, err := identity.NewRecoveryCodes(1)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range identity.NormalizeRecoveryCode(more[0].Code.Expose()) {
			if !strings.ContainsRune(recovery.Alphabet, c) {
				t.Fatalf("drew %q outside the alphabet", c)
			}
			drawn[c] = true
		}
	}
	if len(drawn) != len(recovery.Alphabet) {
		t.Fatalf("200 codes drew %d of %d alphabet characters", len(drawn), len(recovery.Alphabet))
	}
	var phc struct {
		Cases []struct {
			Name, Input string
			Result      *struct {
				ID      string
				Version *int
				Params  map[string]string
				Salt    string `json:"salt_hex"`
				Hash    string `json:"hash_hex"`
			}
		}
	}
	vectors(t, "phc", &phc)
	for _, v := range phc.Cases {
		t.Run(v.Name, func(t *testing.T) {
			p, err := identity.ParsePHC(v.Input)
			if v.Result == nil {
				if err == nil || p != nil {
					t.Fatal("accepted malformed PHC")
				}
				return
			}
			if err != nil || p.ID != v.Result.ID || !reflect.DeepEqual(p.Version, v.Result.Version) || !reflect.DeepEqual(p.Params, v.Result.Params) || hex.EncodeToString(p.Salt) != v.Result.Salt || hex.EncodeToString(p.Hash) != v.Result.Hash {
				t.Fatal("PHC did not round-trip", err)
			}
		})
	}
}
func TestMFASingleUse(t *testing.T) {
	now := time.Unix(1767225600, 0)
	m, err := identity.NewMFAService(identity.MFAOptions{Store: identity.NewMemoryMFAStore(), Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	enrollment, err := m.StartEnrollment(ctx, "user", "Example", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := identity.DecodeTOTPSecret(enrollment.Secret.Expose())
	if err != nil {
		t.Fatal(err)
	}
	var totp identity.TOTP
	code, _ := totp.Code(secret, now)
	if v, err := m.Verify(ctx, "user", code, identity.FactorTOTP); err != nil || v.Valid {
		t.Fatal("pending secret verified")
	}
	if c, err := m.ConfirmEnrollment(ctx, "user", code); !c.Confirmed || err != nil {
		t.Fatal("could not confirm", err)
	}
	if v, err := m.Verify(ctx, "user", code, identity.FactorTOTP); v.Valid || err != nil {
		t.Fatal("replayed enrollment step")
	}
	now = now.Add(time.Minute)
	code, _ = totp.Code(secret, now)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			v, err := m.Verify(ctx, "user", code, identity.FactorTOTP)
			if err != nil {
				t.Error(err)
			}
			if v.Valid {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners", wins.Load())
	}
}

func TestMFAGuessesAreLimitedByDefault(t *testing.T) {
	now := time.Unix(1767225600, 0)
	m, err := identity.NewMFAService(identity.MFAOptions{Store: identity.NewMemoryMFAStore(), Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	enrollment, err := m.StartEnrollment(ctx, "user", "Example", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := identity.DecodeTOTPSecret(enrollment.Secret.Expose())
	code, _ := identity.TOTP{}.Code(secret, now)
	if c, err := m.ConfirmEnrollment(ctx, "user", code); !c.Confirmed || err != nil {
		t.Fatal("could not confirm", err)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for i := range 11 {
		result, err := m.Verify(ctx, "user", wrong, identity.FactorTOTP)
		if i < 10 && (err != nil || result.Valid) {
			t.Fatal("wrong code", i+1, result, err)
		}
		if i == 10 {
			refused, ok := err.(*identity.AccountError)
			if !ok || refused.Code != "rate_limited" {
				t.Fatalf("wrong code 11: got %v %v, want rate_limited", result, err)
			}
		}
	}
	if result, err := m.Verify(ctx, "user", code, identity.FactorTOTP); err == nil && result.Valid {
		t.Fatal("the right code passed while the limit was spent")
	}
}
func TestPasswordCredentialCompatibility(t *testing.T) {
	c := identity.PasswordCredential{Hash: "0394a2ede332c9a13eb82e9b24631604c31df978b4e2f0fbd2c549944f9d79a5", Salt: "salt"}
	h := identity.PasswordHasher{}
	ok, err := h.Verify(t.Context(), "password", c)
	if err != nil || !ok || !h.NeedsRehash(c) {
		t.Fatal("legacy verification", err)
	}
	current, err := h.Hash(t.Context(), "password")
	if err != nil || h.NeedsRehash(current) {
		t.Fatal("current credential", err)
	}
	if ok, err := h.Verify(t.Context(), "wrong", current); ok || err != nil {
		t.Fatal("accepted bad password", err)
	}
	current.Params.Iterations = 1 << 30
	if ok, err := h.Verify(t.Context(), "password", current); ok || err != nil {
		t.Fatal("invalid work factor", err)
	}
}

func TestMFAStoreContract(t *testing.T) {
	contracttest.MFA(t, func(*testing.T) identity.MFAStore { return identity.NewMemoryMFAStore() })
	t.Run("enrollment", func(t *testing.T) {
		contracttest.MFAEnrollment(t, func(*testing.T) identity.EnrollmentStore { return identity.NewMemoryMFAStore() })
	})
}

func TestImportedPasswordVectors(t *testing.T) {
	var suite map[string]json.RawMessage
	vectors(t, "legacy-password-hashes", &suite)
	for format, raw := range suite {
		if format == "description" {
			continue
		}
		var rows []struct {
			Name, Password, Hash string
			Matches              bool
		}
		if err := json.Unmarshal(raw, &rows); err != nil || len(rows) == 0 {
			t.Fatal(format, err)
		}
		for _, row := range rows {
			t.Run(format+"/"+row.Name, func(t *testing.T) {
				got, err := identity.VerifyImportedPassword(t.Context(), row.Password, row.Hash)
				if err != nil || got != row.Matches {
					t.Fatal("match", got, err)
				}
			})
		}
	}
	for _, encoded := range []string{"$2a$31$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm", "$scrypt$ln=19,r=65535,p=1$c2FsdA$ZW1wdHlwYXNzd29yZHNhbA", "$scrypt$ln=9,r=8,p=0$c2FsdA$ZW1wdHlwYXNzd29yZHNhbA"} {
		if ok, err := identity.VerifyImportedPassword(t.Context(), "", encoded); ok || err != nil {
			t.Fatal("invalid work factor", ok, err)
		}
	}
}
