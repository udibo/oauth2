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
			results := concurrent(f.t, 2, func(i int) (bool, error) {
				if i == 0 {
					return f.store.Rotate(f.ctx, v.Refresh.Value.Expose(), n)
				}
				return test.revoke(f)
			})
			if !results[1] {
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
		parents := []oauth2.Token{f.token("a", "a"), f.token("b", "b")}
		next := []oauth2.Token{f.token("next-a", "a"), f.token("next-b", "b")}
		f.save(parents[0])
		f.save(parents[1])
		if countWins(f.t, 2, func(i int) (bool, error) {
			return f.store.Rotate(f.ctx, parents[i].Refresh.Value.Expose(), next[i])
		}) != 2 {
			f.t.Fatal("unrelated rotation failed")
		}
		f.live(next[0], true)
		f.live(next[1], true)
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
