package identity_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestImportedPBKDF2(t *testing.T) {
	v := identity.PBKDF2Verifier{}
	if v.ID() != "pbkdf2" || (identity.PBKDF2Verifier{Name: "django"}).ID() != "django" {
		t.Fatal("wrong verifier ID")
	}
	for _, tc := range []struct{ password, encoded string }{
		{"correct horse battery staple", "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs="},
		{"correct horse battery staple", "$pbkdf2-sha256$i=100000$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ"},
		{"correct horse battery staple", "pbkdf2_sha256$1200000$saltysaltZ12$C9Ifu/vf0K7rJtbR8AmpoVjsmuYPx6DNvrPlgF9JKWc="},
		{"correct horse battery staple", "pbkdf2_sha256$1800000$saltysaltZ12$0KmWmJyDys3Z8//2oLAh7w4d3jPTAc+YCm331V4cTxI="},
		{"päss", "$pbkdf2-sha1$rounds=1$c2FsdA==$8zA11a8XrCanW1PF6SXY9A=="},
		{"päss", "pbkdf2_sha512$2$salt$k8Jcr5ecoTSUhMopzxkGny+niQ5GI+p/E5eVT5/tBj5L/0kSEuhYIS+hmeOhlNotwAkkGLhHqLFkCUe6PwEujQ=="},
		{"päss", "pbkdf2_sha256$2$salt$Ec51fziCXiee3LOoTXtGqrB9UPAwkeKdvK4QgwRkAJ63mLRE1W6cTuzeX89EsmHMURm5ay60R6hQYYXcOZtQSA=="},
		{"password", "$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M"},
		{"correct horse battery staple", "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk"},
		{"correct horse battery staple", "$pbkdf2-sha512$25000$ep1XkerBkkQ9nEqf2h7GMA$OHC.QKuoWT.0XCH3ZICo1XISuV8XWl0/QCT9n37aobxKzOdjc1zmFFVaM0XiKLGJcOV8vojkMdu6SrOpqMcH7Q"},
		{"correct horse battery staple", "$pbkdf2$131000$wReUNvFYXAr3uXZKEzChSw$o/M4.bR5yaQYiGcm4royyrwt4ds"},
	} {
		if !v.CanVerify(tc.encoded) {
			t.Fatal("unrecognized credential")
		}
		ok, err := identity.VerifyImportedPassword(t.Context(), tc.password, tc.encoded)
		if !ok || err != nil {
			t.Fatal("valid import refused", err)
		}
		ok, err = identity.VerifyLegacyPassword(t.Context(), []identity.LegacyPasswordVerifier{v}, "wrong", tc.encoded)
		if ok || err != nil {
			t.Fatal("wrong password accepted", err)
		}
	}
}

func TestImportedPasslibPBKDF2Malformed(t *testing.T) {
	v := identity.PBKDF2Verifier{}
	for _, encoded := range []string{
		"$pbkdf2-sha256$029000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
		"$pbkdf2-sha256$0$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
		"$pbkdf2-sha256$2000001$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
		"$pbkdf2-md5$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
		"$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk$extra",
		"$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EF",
		"$pbkdf2-sha256$29000$abcde$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
		"$pbkdf2-sha256$29000$SZSo+P6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
	} {
		if v.CanVerify(encoded) {
			t.Fatal("malformed passlib hash accepted", encoded)
		}
	}
}

func TestImportedPBKDF2Bounds(t *testing.T) {
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	v := identity.PBKDF2Verifier{}
	for _, s := range []string{
		"pbkdf2_sha256$1000000$salt$" + b64(64),
		"pbkdf2_sha256$2000000$salt$" + b64(32),
		"pbkdf2_sha512$1000000$salt$" + b64(64),
		"pbkdf2_sha1$2000000$salt$" + b64(20),
		"pbkdf2_sha1$666666$salt$" + b64(60),
		"$pbkdf2-sha256$i=1$" + b64(1024) + "$" + b64(16),
	} {
		if !v.CanVerify(s) {
			t.Fatal("refused supported boundary")
		}
	}
	for _, s := range []string{
		"pbkdf2_sha256$1000001$salt$" + b64(64), "pbkdf2_sha1$500001$salt$" + b64(64),
		"pbkdf2_sha256$2000001$salt$" + b64(32), "pbkdf2_sha512$1000001$salt$" + b64(64),
		"pbkdf2_sha1$2000001$salt$" + b64(20), "pbkdf2_sha1$666667$salt$" + b64(60),
		"pbkdf2_sha256$1$salt$", "pbkdf2_sha256$1$salt$" + b64(15), "pbkdf2_sha256$1$salt$" + b64(65),
		"pbkdf2_sha256$1$" + strings.Repeat("x", 1025) + "$" + b64(32),
		"$pbkdf2-sha256$i=1$" + b64(1025) + "$" + b64(32),
		"pbkdf2_sha256$1$salt$" + strings.Repeat("A", 2048),
		"pbkdf2_sha256$0$salt$" + b64(32), "pbkdf2_md5$1$salt$" + b64(32),
		"pbkdf2_sha256$4294967297$salt$" + b64(32), "pbkdf2_sha256$1$salt$%%%%",
		"$pbkdf2-sha256$i=1,rounds=2$c2FsdA$" + b64(32), "$pbkdf2-sha256$i=1$$" + b64(32),
	} {
		if v.CanVerify(s) {
			t.Fatal("accepted malformed or excessive work factor")
		}
		if ok, err := v.Verify(t.Context(), "password", s); ok || err != nil {
			t.Fatal("invalid import", err)
		}
	}
}

type legacyVerifier struct {
	recognize func(string) bool
	check     func(context.Context, string, string) (bool, error)
}

func (legacyVerifier) ID() string                                            { return "application" }
func (v legacyVerifier) CanVerify(s string) bool                             { return v.recognize(s) }
func (v legacyVerifier) Verify(c context.Context, p, s string) (bool, error) { return v.check(c, p, s) }

func TestLegacyVerifierSelection(t *testing.T) {
	match := func(string) bool { return true }
	broken := legacyVerifier{recognize: func(string) bool { panic("bad recognizer") }}
	never := legacyVerifier{recognize: func(string) bool { t.Fatal("tried another verifier after a match"); return false }}
	for _, tc := range []struct {
		name  string
		check func(context.Context, string, string) (bool, error)
		want  bool
		err   error
	}{
		{"verified", func(context.Context, string, string) (bool, error) { return true, nil }, true, nil},
		{"mismatch", func(context.Context, string, string) (bool, error) { return false, nil }, false, nil},
		{"error", func(context.Context, string, string) (bool, error) { return true, errors.New("remote error") }, false, nil},
		{"panic", func(context.Context, string, string) (bool, error) { panic("verifier failed") }, false, nil},
		{"unchecked", func(context.Context, string, string) (bool, error) {
			return false, fmt.Errorf("budget: %w", identity.ErrPasswordNotChecked)
		}, false, identity.ErrPasswordNotChecked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := &legacyVerifier{recognize: match, check: tc.check}
			list := []identity.LegacyPasswordVerifier{nil, broken, selected, never}
			if identity.FindLegacyVerifier(list, "hash") != selected {
				t.Fatal("unexpected verifier")
			}
			got, err := identity.VerifyLegacyPassword(t.Context(), list, "pw", "hash")
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatal(got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := identity.VerifyLegacyPassword(ctx, []identity.LegacyPasswordVerifier{never}, "pw", "hash"); ok || !errors.Is(err, context.Canceled) {
		t.Fatal(ok, err)
	}
	if ok, err := identity.VerifyLegacyPassword(t.Context(), nil, "pw", "hash"); ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestLockoutUncheckedImport(t *testing.T) {
	clock := func() time.Time { return time.Unix(10, 0) }
	store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	l := identity.DefaultAccountLockout{Store: store, Clock: clock, MaxAttempts: 1}
	ctx := t.Context()
	if ok, err := l.CheckPassword(ctx, "user", func(context.Context) (bool, error) {
		return false, fmt.Errorf("budget: %w", identity.ErrPasswordNotChecked)
	}); ok || err != nil {
		t.Fatal(ok, err)
	}
	if st, err := l.Status(ctx, "user"); err != nil || st.Locked || st.Failures != 0 {
		t.Fatal("unchecked attempt counted", st, err)
	}
	remoteErr := errors.New("remote timeout")
	if ok, err := l.CheckPassword(ctx, "user", func(context.Context) (bool, error) { return false, remoteErr }); ok || !errors.Is(err, remoteErr) {
		t.Fatal(ok, err)
	}
	if st, err := l.Status(ctx, "user"); err != nil || !st.Locked || st.Failures != 1 {
		t.Fatal("remote attempt uncounted", st, err)
	}
}

func TestArgon2MigrationLimits(t *testing.T) {
	const suffix = "$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	for _, prefix := range []string{"$argon2id$v=20$m=65536,t=2,p=1", "$argon2id$v=19$m=0,t=2,p=1", "$argon2id$v=19$m=65537,t=1,p=1", "$argon2id$v=19$m=65536,t=5,p=1", "$argon2id$v=19$m=32,t=2,p=17", "$argon2id$v=19$m=32,t=0,p=0", "$argon2id$v=19$m=32,t=1,m=32"} {
		if ok, err := identity.Argon2Verifier.Verify(t.Context(), "password", prefix+suffix); err != nil || ok {
			t.Fatal("invalid import accepted", err)
		}
	}
	verifiers := []identity.LegacyPasswordVerifier{identity.Argon2Verifier, identity.BcryptVerifier, identity.ScryptVerifier}
	ok, err := identity.VerifyLegacyPassword(t.Context(), verifiers, "password", "$argon2id$v=19$m=65536,t=2,p=1"+suffix)
	if err != nil || !ok {
		t.Fatal("service migration verifier", err)
	}
}
