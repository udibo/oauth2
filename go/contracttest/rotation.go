package contracttest

import (
	"fmt"

	"github.com/udibo/oauth2/go"
)

// A memory transaction has no externally visible intermediate claim. Start
// both operations together, as the shared non-pausable adapter profile does.
func rotationRaces(run tokenTest) {
	run("refuses-rotate-member-family-revoked", func(f *tokenCase) {
		v, n := f.token("parent", "family"), f.token("next", "family")
		f.save(v)
		f.revokeFamily("family", true)
		f.rotate(v, n, false)
		f.live(v, false)
		f.live(n, false)
	})
	run("revokes-successor-rotation-committed-before", func(f *tokenCase) {
		v, n := f.token("parent", "family"), f.token("next", "family")
		f.save(v)
		f.rotate(v, n, true)
		f.revokeFamily("family", true)
		f.live(v, false)
		f.live(n, false)
	})
	for _, test := range []struct {
		id     string
		revoke func(*tokenCase) (bool, error)
	}{
		{"leaves-no-live-member-family", func(f *tokenCase) (bool, error) { return f.store.RevokeFamily(f.ctx, "family") }},
		{"leaves-no-live-member-code", func(f *tokenCase) (bool, error) {
			return f.store.RevokeCode(f.ctx, "code", new(f.sub.Client.ClientID()), nil)
		}},
		{"leaves-no-live-member-users", func(f *tokenCase) (bool, error) { return f.store.RevokeByUser(f.ctx, f.sub.User.UserID()) }},
	} {
		run(test.id, func(f *tokenCase) {
			v, n := f.token("parent", "family"), f.token("next", "family")
			v.Code = oauth2.MustSecret("code")
			f.save(v)
			results := raceStoreCalls(func() (bool, error) { return f.store.Rotate(f.ctx, v.Refresh.Value.Expose(), n) }, func() (bool, error) { return test.revoke(f) })
			for _, result := range results {
				if result.err != nil {
					f.t.Fatal(result.err)
				}
			}
			if !results[1].ok {
				f.t.Fatal("revocation did not find the family")
			}
			f.live(v, false)
			f.live(n, false)
		})
	}
	run("leaves-no-live-member-revoke", func(f *tokenCase) {
		for _, rotateFirst := range []bool{false, true} {
			family := fmt.Sprintf("family-%t", rotateFirst)
			v, n := f.token("parent-"+family, family), f.token("next-"+family, family)
			f.save(v)
			if rotateFirst {
				f.rotate(v, n, true)
			}
			ok, err := revokeLikeTheEndpoint(f, v.Refresh.Value.Expose())
			if err != nil {
				f.t.Fatal(err)
			}
			if !ok {
				f.t.Fatal("revoking a rotated-out token found neither the live token nor its tombstone with RotatedAt and its family, so the family was never revoked")
			}
			if !rotateFirst {
				f.rotate(v, n, false)
			}
			f.live(v, false)
			f.live(n, false)
		}
	})
	run("does-not-hold-rotation-another", func(f *tokenCase) {
		a, b := f.token("a", "a"), f.token("b", "b")
		nextA, nextB := f.token("next-a", "a"), f.token("next-b", "b")
		f.save(a)
		f.save(b)
		results := raceStoreCalls(func() (bool, error) { return f.store.Rotate(f.ctx, a.Refresh.Value.Expose(), nextA) }, func() (bool, error) { return f.store.Rotate(f.ctx, b.Refresh.Value.Expose(), nextB) })
		for _, r := range results {
			if !r.ok || r.err != nil {
				f.t.Fatal("unrelated rotation failed", r.err)
			}
		}
		f.live(nextA, true)
		f.live(nextB, true)
	})
	run("leaves-parent-live-persists-nothing", func(f *tokenCase) {
		v, bad := f.token("parent", "family"), f.token("invalid", "family")
		f.save(v)
		bad.Refresh.Value = oauth2.MustSecret("")
		ok, _ := f.store.Rotate(f.ctx, v.Refresh.Value.Expose(), bad)
		if ok || f.access(bad) != nil {
			f.t.Fatal("invalid rotation persisted a token")
		}
		f.live(v, true)
		n := f.token("next", "family")
		f.rotate(v, n, true)
		f.live(n, true)
	})
}

type storeCallResult struct {
	ok  bool
	err error
}

func raceStoreCalls(a, b func() (bool, error)) [2]storeCallResult {
	start := make(chan struct{})
	first := make(chan storeCallResult, 1)
	go func() {
		<-start
		ok, err := a()
		first <- storeCallResult{ok, err}
	}()
	close(start)
	ok, err := b()
	return [2]storeCallResult{<-first, {ok, err}}
}

// revokeLikeTheEndpoint revokes the parent as the TypeScript, Rust and Python
// revocation endpoints do (Go's own endpoint revokes a live token's family
// directly): a revoke that finds the token already rotated out must see its
// tombstone, with RotatedAt and its family, so the family can be revoked.
func revokeLikeTheEndpoint(f *tokenCase, value string) (bool, error) {
	if ok, err := f.store.Revoke(f.ctx, value, oauth2.RefreshTokenHint); ok || err != nil {
		return ok, err
	}
	spent, err := f.store.GetRevokedRefreshToken(f.ctx, value)
	if err != nil || spent == nil || spent.Refresh == nil || spent.Refresh.RotatedAt == nil || spent.Refresh.FamilyID == "" {
		return false, err
	}
	return f.store.RevokeFamily(f.ctx, spent.Refresh.FamilyID)
}
