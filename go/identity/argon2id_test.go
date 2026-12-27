package identity_test

import (
	"github.com/udibo/oauth2/go/identity"
	"testing"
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
