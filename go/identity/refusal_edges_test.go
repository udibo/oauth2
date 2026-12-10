package identity_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestBreachedPasswordValidatorOptionsAndResponses(t *testing.T) {
	for name, o := range map[string]identity.BreachedPasswordOptions{
		"negative threshold": {Threshold: -1},
		"negative timeout":   {Timeout: -1},
		"negative maximum":   {MaxResponseBytes: -1},
		"unbounded maximum":  {MaxResponseBytes: 1<<63 - 1},
	} {
		if v, err := identity.NewBreachedPasswordValidator(o); err == nil || v != nil {
			t.Error(name)
		}
	}
	if v, err := identity.NewBreachedPasswordValidator(identity.BreachedPasswordOptions{}); err != nil || v == nil {
		t.Fatal("defaults refused", err)
	}
	body := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/5BAA6" {
			http.Redirect(w, r, "/range/5BAA6", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	check := func(base string) string {
		t.Helper()
		v, err := identity.NewBreachedPasswordValidator(identity.BreachedPasswordOptions{Client: srv.Client(), BaseURL: srv.URL + base})
		if err != nil {
			t.Fatal(err)
		}
		reason, err := v(t.Context(), "password")
		if err != nil {
			t.Fatal(err)
		}
		return reason
	}
	body = "\r\n\r\n"
	if !strings.Contains(check("/range/"), "couldn't be checked") {
		t.Error("empty range answered as allowed")
	}
	body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n"
	if !strings.Contains(check("/range/"), "data breach") {
		t.Error("breached password allowed")
	}
	if !strings.Contains(check("/redirect/"), "couldn't be checked") {
		t.Error("redirect followed")
	}
}

func TestImportedPasswordRefusesOversizedAndUnknownHashes(t *testing.T) {
	ctx := t.Context()
	if ok, err := identity.VerifyImportedPassword(ctx, "pw", "$2b$"+strings.Repeat("a", 4100)); ok || err != nil {
		t.Error("oversized hash", ok, err)
	}
	if ok, err := identity.VerifyImportedPassword(ctx, "pw", "$md5$abc"); ok || !errors.Is(err, identity.ErrPasswordFormat) {
		t.Error("unknown format", ok, err)
	}
	salt := base64.RawStdEncoding.EncodeToString([]byte("salt"))
	hash := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	for _, encoded := range []string{
		"$scrypt$ln=4,r=8$" + salt + "$" + hash,
		"$scrypt$v=1$ln=4,r=8,p=1$" + salt + "$" + hash,
		"$scrypt$ln=4,r=8,p=1$" + salt + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 8)),
		"pbkdf2_sha256$1000$salt",
	} {
		if ok, err := identity.VerifyImportedPassword(ctx, "pw", encoded); ok {
			t.Error("accepted", encoded, err)
		}
	}
	if identity.ImportedHashVerifier("md5").CanVerify("$md5$abc") {
		t.Error("unknown verifier claimed a hash")
	}
	if ok, err := identity.BcryptVerifier.Verify(ctx, "pw", "$scrypt$ln=4,r=8,p=1$"+salt+"$"+hash); ok || err != nil {
		t.Error("verifier for another format", ok, err)
	}
}

func TestLockoutRefusesMissingInputsAndInvalidStoreCalls(t *testing.T) {
	now := time.Unix(1000, 0)
	store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	l := identity.AccountLockout{Store: store, Clock: func() time.Time { return now }}
	for name, verify := range map[string]func(context.Context) (bool, error){"no verifier": nil} {
		if ok, err := l.CheckPassword(t.Context(), "u1", verify); ok || err == nil {
			t.Error(name)
		}
	}
	if ok, err := l.CheckPassword(t.Context(), "", func(context.Context) (bool, error) { return true, nil }); ok || err == nil {
		t.Error("no user")
	}
	if _, err := store.Lock(t.Context(), "u1", 0, now.Add(time.Minute), now); err == nil {
		t.Error("lock without an observed count")
	}
	if _, err := store.Lock(t.Context(), "u1", 1, now, now); err == nil {
		t.Error("lock ending now")
	}
	if err := store.Release(t.Context(), "u1", 0, now); err == nil {
		t.Error("release with no threshold")
	}
}

func TestMemoryMFAStoreAndServiceRefuseMissingUsers(t *testing.T) {
	s := identity.NewMemoryMFAStore()
	ctx := t.Context()
	if err := s.SetPendingTOTP(ctx, "", "secret"); err == nil {
		t.Error("pending without user")
	}
	if err := s.SetPendingTOTP(ctx, "u1", ""); err == nil {
		t.Error("pending without secret")
	}
	if err := s.SetRecoveryHashes(ctx, "", []string{"h"}); err == nil {
		t.Error("recovery without user")
	}
	if err := s.StartMFA(ctx, "u1", ""); err == nil {
		t.Error("start without secret")
	}
	svc, err := identity.NewMFAService(identity.MFAOptions{Store: s, Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Disable(ctx, ""); err == nil {
		t.Error("disable without user")
	}
}

func TestTokenFlowRefusals(t *testing.T) {
	now := time.Unix(1000, 0)
	store := identity.NewMemoryTokenFlowStore()
	f := identity.TokenFlow{Store: store, Clock: func() time.Time { return now }}
	ctx := t.Context()
	for name, o := range map[string]identity.TokenOptions{
		"no purpose":    {Subject: "u1", Lifetime: time.Minute},
		"no subject":    {Purpose: "p", Lifetime: time.Minute},
		"zero lifetime": {Purpose: "p", Subject: "u1"},
	} {
		if _, err := f.Create(ctx, o); err == nil {
			t.Error(name)
		}
	}
	if _, _, err := (identity.TokenFlow{}).Inspect(ctx, "p", "x"); err == nil {
		t.Error("inspect without a store")
	}
	if status, r, err := f.Inspect(ctx, "p", ""); status != identity.TokenInvalid || r != nil || err != nil {
		t.Error("empty token", status, err)
	}
	for name, r := range map[string]identity.TokenFlowRecord{
		"no hash":    {Purpose: "p", Subject: "u1"},
		"no purpose": {TokenHash: "h", Subject: "u1"},
		"no subject": {TokenHash: "h", Purpose: "p"},
	} {
		if err := store.Save(ctx, r); err == nil {
			t.Error(name)
		}
	}
	record := identity.TokenFlowRecord{TokenHash: "h", Purpose: "p", Subject: "u1", CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := store.Save(ctx, record); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, record); err == nil {
		t.Error("hash issued twice")
	}
}
