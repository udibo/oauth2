package identity_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestPasswordMigration(t *testing.T) {
	ctx := t.Context()
	policy := func(a, b bool) *identity.MixedPasswordHasher {
		h, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{WriteArgon2id: a, MigrateFromArgon2id: b})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if _, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{WriteArgon2id: true, MigrateFromArgon2id: true}); err == nil {
		t.Fatal("contradictory policy")
	}
	reader, forward, reverse := policy(false, false), policy(true, false), policy(false, true)
	const password = "test-owl-123"
	old, err := reader.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := forward.Verify(ctx, password, old); err != nil || !ok || !forward.NeedsRehash(old) {
		t.Fatal("forward migration")
	}
	argon, err := forward.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := reader.Verify(ctx, password, argon); err != nil || !ok || reader.NeedsRehash(argon) || forward.NeedsRehash(argon) || !reverse.NeedsRehash(argon) {
		t.Fatal("rollback")
	}
	if ok, err := reverse.Verify(ctx, "mistake", argon); err != nil || ok {
		t.Fatal("wrong password")
	}
	var uninitialized identity.MixedPasswordHasher
	if ok, err := uninitialized.Verify(ctx, password, argon); err == nil || ok {
		t.Fatal("zero-value reader requires configuration")
	}
	argon.Params.Settings = "v=19,m=99999999,p=1"
	if ok, err := reader.Verify(ctx, password, argon); err != nil || ok {
		t.Fatal("unbounded memory")
	}
}

func TestNativePasswordAdmission(t *testing.T) {
	h := identity.NewArgon2idPasswordHasher()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Hash(ctx, "owl"); !errors.Is(err, context.Canceled) {
		t.Fatalf("hash after cancellation: %v", err)
	}
	c := identity.PasswordCredential{Salt: "00112233445566778899aabbccddeeff", Hash: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", Params: &identity.PasswordParams{Algorithm: "argon2id", Iterations: 2}}
	for _, settings := range []string{"v=19,m=19456,p=1", "v=19,m=65536,p=1"} {
		c.Params.Settings = settings
		if _, err := h.Verify(ctx, "owl", c); !errors.Is(err, context.Canceled) {
			t.Fatalf("verify after cancellation: %v", err)
		}
		if h.NeedsRehash(c) != (settings == "v=19,m=19456,p=1") {
			t.Fatal("memory migration would lower the work factor")
		}
	}
	if _, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{PBKDF2: identity.PBKDF2PasswordHasher{Iterations: 3, MaxIterations: 2}}); err == nil {
		t.Fatal("accepted writer above reader limit")
	}
}

func TestMixedSignInWork(t *testing.T) {
	ctx := t.Context()
	users := newMemUsers()
	pb := identity.PBKDF2PasswordHasher{Iterations: 8}
	old, err := pb.Hash(ctx, "valid")
	if err != nil {
		t.Fatal(err)
	}
	user, err := users.Create(ctx, memProfile{Login: "owl"}, old)
	if err != nil {
		t.Fatal(err)
	}
	argon, err := identity.NewArgon2idPasswordHasher().Hash(ctx, "valid")
	if err != nil {
		t.Fatal(err)
	}
	weak, over := old, old
	weak.Params = &identity.PasswordParams{Algorithm: identity.PBKDF2SHA256, Iterations: 3}
	over.Params = &identity.PasswordParams{Algorithm: identity.PBKDF2SHA256, Iterations: 9}
	bad := argon
	bad.Salt = "bad"
	for _, write := range []bool{false, true} {
		h, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{WriteArgon2id: write, PBKDF2: pb})
		if err != nil {
			t.Fatal(err)
		}
		var work []string
		identity.TraceMixedWork(h, func(alg string, n int) { work = append(work, fmt.Sprintf("%s:%d", alg, n)) })
		var zero time.Duration
		svc, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{Users: users, Passwords: h, Clock: time.Now, FailedSignInFloor: &zero})
		if err != nil {
			t.Fatal(err)
		}
		for i, row := range []*identity.PasswordCredential{nil, nil, &old, &argon, &bad, &weak, &over} {
			name := "owl"
			if i == 0 {
				name = "absent"
			}
			users.byID[user.ID].credential = row
			work = nil
			id, err := svc.SignIn(ctx, name, "wrong")
			want := []string{"pb:8", "pb:1", "argon:19456", "argon:32768", "argon:65536"}
			if row == &weak {
				want[0], want[1] = "pb:3", "pb:6"
			}
			if id != "" || err != nil || !slices.Equal(work, want) {
				t.Fatalf("case %d: %v %v", i, work, err)
			}
		}
	}
}

func TestStandaloneArgonProfiles(t *testing.T) {
	ctx := t.Context()
	h := identity.NewArgon2idPasswordHasher()
	c, err := h.Hash(ctx, "forest owl")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.Verify(ctx, "forest owl", c); err != nil || !ok {
		t.Fatal("standalone hash", err)
	}
	c.Params.Settings = "v=19,m=19456,p=1"
	if ok, err := h.Verify(ctx, "forest owl", c); err != nil || ok {
		t.Fatal("used default memory for smaller profile", err)
	}
	c.Params.Settings = "v=19,m=65536,p=1"
	if ok, err := h.Verify(ctx, "forest owl", c); err != nil || ok {
		t.Fatal("used default memory for larger profile", err)
	}
	c.Params.Settings = "v=19,m=32768,p=1"
	var zero identity.Argon2idPasswordHasher
	if ok, err := zero.Verify(ctx, "forest owl", c); err == nil || ok {
		t.Fatal("uninitialized hasher")
	}
}

func TestNativeProfilesAndLimits(t *testing.T) {
	ctx := t.Context()
	pb := identity.PBKDF2PasswordHasher{Iterations: 8}
	h, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{WriteArgon2id: true, PBKDF2: pb})
	if err != nil {
		t.Fatal(err)
	}
	for m, digest := range map[int]string{19456: "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250", 65536: "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e"} {
		row := identity.PasswordCredential{Salt: "00112233445566778899aabbccddeeff", Hash: digest, Params: &identity.PasswordParams{Algorithm: "argon2id", Iterations: 2, Settings: fmt.Sprintf("v=19,m=%d,p=1", m)}}
		if ok, err := h.Verify(ctx, "forest owl", row); !ok || err != nil || h.NeedsRehash(row) != (m == 19456) {
			t.Fatal(m, err)
		}
		bad := row
		bad.Hash = "bad"
		upper := row
		upper.Salt = "00112233445566778899AABBCCDDEEFF"
		missing := row
		missing.Params = &identity.PasswordParams{Algorithm: "argon2id", Iterations: 2}
		for _, c := range []identity.PasswordCredential{bad, upper, missing} {
			if ok, err := identity.NewArgon2idPasswordHasher().Verify(ctx, "forest owl", c); ok || err != nil {
				t.Fatal("invalid argon", err)
			}
		}
	}
	old, err := pb.Hash(ctx, "forest owl")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []identity.PasswordParams{{Algorithm: identity.PBKDF2SHA256, Iterations: 8, Settings: "extra"}, {Algorithm: identity.PBKDF2SHA256, Iterations: 10_000_001}} {
		if p.Iterations == 10_000_001 {
			old.Salt = "00112233445566778899aabbccddeeff"
			old.Hash = "88903a0c0fca9750226f54d8a9e1e208f09d50f8616f415ebaa7ca9c670c40fd"
		}
		old.Params = &p
		if ok, err := pb.Verify(ctx, "forest owl", old); ok || err != nil {
			t.Fatal("invalid pb", err)
		}
	}
	if _, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{PBKDF2: identity.PBKDF2PasswordHasher{Iterations: 10_000_001, MaxIterations: 10_000_001}}); err == nil {
		t.Fatal("missing cap")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.Hash(cancelled, "test"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
