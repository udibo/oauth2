package contracttest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// FamilyStore is the combination used by the token-store contract to check
// that rotations, code replays and sign-outs see the same committed records.
type FamilyStore interface {
	oauth2.RefreshTokenStore
	oauth2.AuthorizationCodeTokenStore
}

type tokenCase struct {
	t         *testing.T
	store     FamilyStore
	sub       oauth2.GrantSubject
	otherUser oauth2.User
	at        time.Time
	ctx       context.Context
}

func (f *tokenCase) token(name, family string) oauth2.Token {
	return oauth2.Token{
		AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: f.sub, ExpiresAt: new(f.at.Add(time.Minute))},
		AccessToken:        oauth2.MustSecret("access-" + name),
		Refresh:            &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh-" + name), FamilyID: family, FamilyCreatedAt: new(f.at), ExpiresAt: new(f.at.Add(time.Hour))},
	}
}

func (f *tokenCase) save(v oauth2.Token) {
	f.t.Helper()
	if err := f.store.Save(f.ctx, v); err != nil {
		f.t.Fatal(err)
	}
}
func (f *tokenCase) access(v oauth2.Token) *oauth2.Token {
	f.t.Helper()
	t, err := f.store.GetToken(f.ctx, v.AccessToken.Expose())
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}
func (f *tokenCase) refresh(v oauth2.Token) *oauth2.Token {
	f.t.Helper()
	t, err := f.store.GetRefreshToken(f.ctx, v.Refresh.Value.Expose())
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}
func (f *tokenCase) tomb(v oauth2.Token) *oauth2.Token {
	f.t.Helper()
	t, err := f.store.GetRevokedRefreshToken(f.ctx, v.Refresh.Value.Expose())
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}
func (f *tokenCase) live(v oauth2.Token, want bool) {
	f.t.Helper()
	if (f.access(v) != nil) != want || v.Refresh != nil && (f.refresh(v) != nil) != want {
		f.t.Fatalf("access/refresh liveness for %s, want %v", v.AccessToken, want)
	}
}
func (f *tokenCase) rotate(parent, next oauth2.Token, want bool) {
	f.t.Helper()
	ok, err := f.store.Rotate(f.ctx, parent.Refresh.Value.Expose(), next)
	if err != nil || ok != want {
		f.t.Fatalf("rotate %s: %v, %v; want %v", parent.AccessToken, ok, err, want)
	}
}
func (f *tokenCase) revoke(v oauth2.Token, hint oauth2.TokenHint, want bool) {
	f.t.Helper()
	key := v.AccessToken
	if hint == oauth2.RefreshTokenHint {
		key = v.Refresh.Value
	}
	ok, err := f.store.Revoke(f.ctx, key.Expose(), hint)
	if err != nil || ok != want {
		f.t.Fatalf("revoke %s: %v, %v; want %v", key, ok, err, want)
	}
}
func (f *tokenCase) revokeCode(client, verifier *string, want bool) {
	f.t.Helper()
	ok, err := f.store.RevokeCode(f.ctx, "code", client, verifier)
	if err != nil || ok != want {
		f.t.Fatalf("revokeCode: %v, %v; want %v", ok, err, want)
	}
}
func (f *tokenCase) revokeFamily(family string, want bool) {
	f.t.Helper()
	ok, err := f.store.RevokeFamily(f.ctx, family)
	if err != nil || ok != want {
		f.t.Fatalf("revokeFamily %s: %v, %v; want %v", family, ok, err, want)
	}
}
func (f *tokenCase) revokeUser(want bool) {
	f.t.Helper()
	ok, err := f.store.RevokeByUser(f.ctx, f.sub.User.UserID())
	if err != nil || ok != want {
		f.t.Fatalf("revokeByUser: %v, %v; want %v", ok, err, want)
	}
}
func (f *tokenCase) familyLive(family string, want bool) {
	f.t.Helper()
	ok, err := f.store.HasLiveRefreshToken(f.ctx, family)
	if err != nil || ok != want {
		f.t.Fatalf("hasLiveRefreshToken %s: %v, %v; want %v", family, ok, err, want)
	}
}
func (f *tokenCase) grace(v oauth2.Token, window time.Duration, want bool) {
	f.t.Helper()
	ok, err := f.store.IsWithinReplayGrace(f.ctx, v.Refresh.Value.Expose(), window)
	if err != nil || ok != want {
		f.t.Fatalf("isWithinReplayGrace: %v, %v; want %v", ok, err, want)
	}
}

type tokenTest func(string, func(*tokenCase))

// TokenPersistence runs the Go adapter's client- and verifier-bound token-store
// profile. Each factory invocation must create an isolated store using the supplied
// clock, and return a registered client, a user, and a distinct second user.
func TokenPersistence(t *testing.T, fresh func(*testing.T, oauth2.Clock) (FamilyStore, oauth2.GrantSubject, oauth2.User)) {
	t.Run("[contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]", func(t *testing.T) { t.Skip("this fixture requires verifier-bound revocation") })
	t.Run("[contract:token-store/revokecode/revokecode-ignores-presenting-client-any]", func(t *testing.T) { t.Skip("this fixture requires client-bound revocation") })
	t.Helper()
	run := func(suite string) tokenTest {
		return func(id string, test func(*tokenCase)) {
			t.Run("[contract:"+suite+"/"+id+"]", func(t *testing.T) {
				f := &tokenCase{t: t, ctx: t.Context(), at: time.Unix(1700000000, 0)}
				f.store, f.sub, f.otherUser = fresh(t, func() time.Time { return f.at })
				test(f)
			})
		}
	}
	storeCases := run("token-store")
	tokenLookups(storeCases)
	codeBindings(storeCases)
	refreshFamilies(storeCases)
	rotationRaces(run("token-rotation"))
}

func tokenLookups(run tokenTest) {
	const resource = "https://API.example:443/items/%2F?x=1&x=2"
	run("preserves-exact-resource-through-save", func(f *tokenCase) {
		for _, n := range []string{"owner", "machine"} {
			v := f.token(n, "")
			v.Refresh = nil
			v.Resource = resource
			if n == "machine" {
				v.User = nil
			}
			f.save(v)
			got := f.access(v)
			if got == nil || got.Resource != resource || (got.User == nil) != (v.User == nil) {
				f.t.Fatal("lost resource or subject")
			}
		}
	})
	run("resource-bound-refresh/preserves-exact-resource-through-save", func(f *tokenCase) {
		v := f.token("member", "family")
		v.Resource = resource
		f.save(v)
		a, r := f.access(v), f.refresh(v)
		if a == nil || r == nil || a.Resource != resource || r.Resource != resource {
			f.t.Fatal("lost resource binding")
		}
	})
	run("resource-bound-refresh/preserves-exact-resource-rotations-successor", func(f *tokenCase) {
		v, n := f.token("old", "family"), f.token("new", "family")
		v.Resource = resource
		n.Resource = resource
		f.save(v)
		f.rotate(v, n, true)
		for _, row := range []*oauth2.Token{f.access(n), f.refresh(n), f.tomb(v)} {
			if row == nil || row.Resource != resource {
				f.t.Fatal("rotation lost binding")
			}
		}
	})
	run("save-gettoken/round-trips-access-only-token", func(f *tokenCase) {
		v := f.token("access", "")
		v.Refresh = nil
		f.save(v)
		a := f.access(v)
		if a == nil || a.Client == nil || a.Client.ClientID() != v.Client.ClientID() || a.User == nil || a.User.UserID() != v.User.UserID() || a.ExpiresAt == nil || !a.ExpiresAt.Equal(*v.ExpiresAt) {
			f.t.Fatal("access token lost identity or expiry")
		}
	})
	run("save-gettoken/returns-undefined-unknown-access-token", func(f *tokenCase) {
		if f.access(f.token("unknown", "")) != nil {
			f.t.Fatal("found unknown access token")
		}
	})
	run("tokens-no-user/round-trips-token-no-user", func(f *tokenCase) {
		v := f.token("machine", "")
		v.Refresh = nil
		v.User = nil
		f.save(v)
		a := f.access(v)
		if a == nil || a.Client == nil || a.Client.ClientID() != v.Client.ClientID() || a.User != nil {
			f.t.Fatal("wrong machine subject")
		}
	})
	run("tokens-no-user/revokes-token-no-user", func(f *tokenCase) {
		v := f.token("machine", "")
		v.Refresh = nil
		v.User = nil
		f.save(v)
		f.revoke(v, oauth2.AccessTokenHint, true)
		f.live(v, false)
	})
	run("save-getrefreshtoken/round-trips-refresh-token", func(f *tokenCase) {
		v := f.token("member", "family")
		f.save(v)
		r := f.refresh(v)
		if r == nil || r.Client == nil || r.Client.ClientID() != v.Client.ClientID() || r.Refresh == nil || !r.Refresh.Value.Equal(v.Refresh.Value) || r.Refresh.ExpiresAt == nil || !r.Refresh.ExpiresAt.Equal(*v.Refresh.ExpiresAt) {
			f.t.Fatal("refresh lookup lost credential fields")
		}
	})
	run("save-gettoken/finds-nothing-by-placeholder-access-token", func(f *tokenCase) {
		f.save(f.token("placeholder-access", "placeholder-family"))
		if t, err := f.store.GetToken(f.ctx, oauth2.SecretPlaceholder); err != nil || t != nil {
			f.t.Fatal("placeholder found a token", err)
		}
	})
	run("save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token", func(f *tokenCase) {
		f.save(f.token("placeholder-refresh", "placeholder-family"))
		if t, err := f.store.GetRefreshToken(f.ctx, oauth2.SecretPlaceholder); err != nil || t != nil {
			f.t.Fatal("placeholder found a refresh token", err)
		}
	})
	run("save-getrefreshtoken/returns-undefined-unknown-refresh-token", func(f *tokenCase) {
		if f.refresh(f.token("unknown", "")) != nil {
			f.t.Fatal("found unknown refresh token")
		}
	})
	for _, tc := range []struct {
		id   string
		hint oauth2.TokenHint
	}{{"revokes-access-token-string", oauth2.AccessTokenHint}, {"revokes-refresh-token-string-hint", oauth2.RefreshTokenHint}} {
		run("revoke/"+tc.id, func(f *tokenCase) {
			v := f.token("member", "family")
			if tc.hint == oauth2.AccessTokenHint {
				v.Refresh = nil
			}
			f.save(v)
			f.revoke(v, tc.hint, true)
			f.live(v, false)
		})
	}
	run("revoke/returns-false-unknown-token-string", func(f *tokenCase) { f.revoke(f.token("missing", ""), oauth2.AccessTokenHint, false) })
	run("revoke/answers-true-only-call-removed", func(f *tokenCase) {
		v := f.token("member", "")
		v.Refresh = nil
		f.revoke(v, oauth2.AccessTokenHint, false)
		f.save(v)
		f.revoke(v, oauth2.AccessTokenHint, true)
		f.revoke(v, oauth2.AccessTokenHint, false)
	})
	run("revoke/claims-saved-refresh-token-exactly", func(f *tokenCase) {
		v := f.token("member", "family")
		f.save(v)
		const n = 16
		var wg sync.WaitGroup
		start := make(chan struct{})
		claims := make(chan bool, n)
		for range n {
			wg.Go(func() {
				<-start
				ok, err := f.store.Revoke(f.ctx, v.Refresh.Value.Expose(), oauth2.RefreshTokenHint)
				if err != nil {
					f.t.Error(err)
				}
				claims <- ok
			})
		}
		close(start)
		wg.Wait()
		close(claims)
		wins := 0
		for ok := range claims {
			if ok {
				wins++
			}
		}
		if wins != 1 {
			f.t.Fatalf("%d owners of the same claim", wins)
		}
		f.live(v, false)
	})
	run("revokebyuser/revokes-every-access-refresh-token", func(f *tokenCase) {
		records := []oauth2.Token{f.token("a", "one"), f.token("b", "two"), f.token("legacy", ""), f.token("access", "")}
		records[3].Refresh = nil
		for _, v := range records {
			f.save(v)
		}
		other := f.token("other", "other")
		other.User = f.otherUser
		f.save(other)
		f.revokeUser(true)
		for _, v := range records {
			f.live(v, false)
		}
		f.live(other, true)
		f.revokeUser(false)
	})
	run("revokebyuser/keeps-users-families-revoked-after", func(f *tokenCase) {
		v := f.token("initial", "family")
		f.save(v)
		f.revokeUser(true)
		late := f.token("late", "family")
		f.rotate(v, late, false)
		f.live(late, false)
		newFamily := f.token("new", "new-family")
		f.save(newFamily)
		f.live(newFamily, true)
	})
	run("revokebyuser/answers-false-user-no-tokens", func(f *tokenCase) { f.revokeUser(false) })
}

func codeBindings(run tokenTest) {
	run("revokecode/revokes-every-token-issued-under", func(f *tokenCase) {
		first, second := f.token("a", ""), f.token("b", "")
		first.Refresh = nil
		second.Refresh = nil
		first.Code = oauth2.MustSecret("code")
		second.Code = oauth2.MustSecret("code")
		f.save(first)
		f.save(second)
		f.revokeCode(nil, nil, true)
		f.live(first, false)
		f.live(second, false)
	})
	run("revokecode/returns-false-no-tokens-were", func(f *tokenCase) { f.revokeCode(nil, nil, false) })
	// Each rejected presentation must preserve the live token and its binding,
	// including the family's successor after the original credential rotated.
	for _, tc := range []struct {
		id                                                         string
		wrongClient, wrongVerifier, unbound, rotated, omitVerifier bool
	}{
		{id: "revokes-nothing-client-other-than", wrongClient: true, omitVerifier: true},
		{id: "revokes-client-codes-tokens-were", wrongClient: true, omitVerifier: true},
		{id: "revokes-nothing-rotated-family-client", wrongClient: true, rotated: true, omitVerifier: true},
		{id: "revokes-nothing-codeverifierhash-other-than", wrongVerifier: true},
		{id: "revokes-codeverifierhash-codes-tokens-were", wrongVerifier: true},
		{id: "revokes-nothing-another-client-presents", wrongClient: true},
		{id: "revokes-nothing-codeverifierhash-codes-tokens", unbound: true, wrongVerifier: true},
		{id: "revokes-code-saved-codeverifierhash-none", omitVerifier: true},
		{id: "revokes-nothing-rotated-family-codeverifierhash", wrongVerifier: true, rotated: true},
	} {
		run("revokecode/"+tc.id, func(f *tokenCase) {
			v := f.token("original", "fam")
			v.Code = oauth2.MustSecret("code")
			if !tc.unbound {
				v.CodeVerifierHash = "bound-verifier"
			}
			f.save(v)
			live := v
			if tc.rotated {
				live = f.token("successor", "fam")
				f.rotate(v, live, true)
			}
			client := f.sub.Client.ClientID()
			var proof *string
			if !tc.omitVerifier {
				proof = new("bound-verifier")
			}
			if tc.wrongClient || tc.wrongVerifier {
				presentedClient, presentedProof := client, proof
				if tc.wrongClient {
					presentedClient = "unrelated-client"
				}
				if tc.wrongVerifier {
					presentedProof = new("wrong")
				}
				f.revokeCode(&presentedClient, presentedProof, false)
				f.live(live, true)
			}
			if tc.unbound {
				proof = nil
			}
			f.revokeCode(&client, proof, true)
			f.live(live, false)
		})
	}
}

func refreshFamilies(run tokenTest) {
	rotation := func(id string, test func(*tokenCase)) { run("refresh-token-rotation/"+id, test) }
	rotation("keeps-rotated-out-refresh-token", func(f *tokenCase) {
		v := f.token("parent", "family")
		f.save(v)
		f.revoke(v, oauth2.RefreshTokenHint, true)
		r := f.tomb(v)
		if r == nil || r.Refresh == nil || r.Refresh.FamilyID != v.Refresh.FamilyID || !r.Refresh.Value.Equal(v.Refresh.Value) {
			f.t.Fatal("missing tombstone or family")
		}
	})
	rotation("does-not-report-live-refresh", func(f *tokenCase) {
		v := f.token("live", "fam")
		f.save(v)
		if f.tomb(v) != nil {
			f.t.Fatal("live credential marked revoked")
		}
	})
	rotation("returns-undefined-refresh-token-was", func(f *tokenCase) {
		if f.tomb(f.token("missing", "fam")) != nil {
			f.t.Fatal("tombstone for unknown credential")
		}
	})
	for _, id := range []string{"revokes-every-live-member-replayed", "leaves-other-families-untouched"} {
		rotation(id, func(f *tokenCase) {
			a, b, c := f.token("a", "fam"), f.token("b", "fam"), f.token("c", "other")
			f.save(a)
			f.save(b)
			f.save(c)
			f.revokeFamily("fam", true)
			f.live(a, false)
			f.live(b, false)
			f.live(c, true)
		})
	}
	rotation("returns-false-family-has-no", func(f *tokenCase) { f.revokeFamily("missing", false) })
	rotation("rotates-call-parent-spent-stamped", func(f *tokenCase) {
		v, n := f.token("v", "fam"), f.token("n", "fam")
		f.save(v)
		f.rotate(v, n, true)
		f.live(v, false)
		f.live(n, true)
		r := f.tomb(v)
		if r == nil || r.Refresh == nil || r.Refresh.FamilyID != "fam" || r.Refresh.RotatedAt == nil || !r.Refresh.RotatedAt.Equal(f.at) {
			f.t.Fatal("missing rotation stamp on the store clock")
		}
	})
	rotation("refuses-rotate-refresh-token-no", func(f *tokenCase) {
		v, n := f.token("v", "fam"), f.token("n", "fam")
		f.save(v)
		f.rotate(v, n, true)
		revoked := f.token("revoked", "fam")
		f.save(revoked)
		f.revoke(revoked, oauth2.RefreshTokenHint, true)
		for _, parent := range []oauth2.Token{v, revoked} {
			candidate := f.token("candidate-"+parent.AccessToken.Expose(), "fam")
			f.rotate(parent, candidate, false)
			f.live(candidate, false)
			if f.tomb(candidate) != nil {
				f.t.Fatal("losing candidate left tombstone")
			}
		}
	})
	rotation("finds-rotated-out-tokens-family", func(f *tokenCase) {
		v, n := f.token("v", "fam"), f.token("n", "fam")
		f.save(v)
		f.rotate(v, n, true)
		r := f.tomb(v)
		if r == nil || r.Refresh == nil || r.Refresh.FamilyID != "fam" {
			f.t.Fatal("missing tombstone family")
		}
		f.revokeFamily(r.Refresh.FamilyID, true)
		f.live(n, false)
	})
	rotation("revokes-rotated-successors-replayed-codes", func(f *tokenCase) {
		v, n, last := f.token("v", "fam"), f.token("n", "fam"), f.token("last", "fam")
		v.Code = oauth2.MustSecret("code")
		f.save(v)
		f.rotate(v, n, true)
		f.rotate(n, last, true)
		other := f.token("other", "other")
		f.save(other)
		f.live(last, true)
		f.revokeCode(new(f.sub.Client.ClientID()), nil, true)
		f.live(last, false)
		f.familyLive("fam", false)
		f.live(other, true)
	})
	rotation("leaves-rotatedat-unset-token-revoked", func(f *tokenCase) {
		v := f.token("v", "fam")
		f.save(v)
		f.revoke(v, oauth2.RefreshTokenHint, true)
		r := f.tomb(v)
		if r == nil || r.Refresh == nil || r.Refresh.RotatedAt != nil {
			f.t.Fatal("explicit revocation marked as rotation")
		}
	})
	rotation("reports-whether-family-still-has", func(f *tokenCase) {
		v := f.token("v", "fam")
		f.save(v)
		f.save(f.token("other", "other"))
		f.familyLive("fam", true)
		f.revoke(v, oauth2.RefreshTokenHint, true)
		f.familyLive("fam", false)
		f.familyLive("other", true)
		f.familyLive("unknown", false)
	})
	rotation("does-not-count-expired-refresh", func(f *tokenCase) {
		v := f.token("v", "fam")
		v.Refresh.ExpiresAt = new(f.at)
		f.save(v)
		f.familyLive("fam", false)
	})
	rotation("returns-tombstone-token-inside-replay", func(f *tokenCase) {
		v, n := f.token("v", "fam"), f.token("n", "fam")
		f.save(v)
		f.rotate(v, n, true)
		r := f.tomb(v)
		if r == nil || r.Refresh == nil || r.Refresh.FamilyID != "fam" || r.Refresh.RotatedAt == nil {
			f.t.Fatal("missing rotated tombstone")
		}
		f.grace(v, time.Minute, true)
		f.revokeFamily(r.Refresh.FamilyID, true)
		f.live(n, false)
	})
	rotation("judges-rotated-out-token-inside", func(f *tokenCase) {
		v, n := f.token("v", "fam"), f.token("n", "fam")
		f.save(v)
		f.rotate(v, n, true)
		f.grace(v, time.Second, true)
		f.at = f.at.Add(1200 * time.Millisecond)
		f.grace(v, time.Second, false)
		f.grace(v, time.Hour, true)
	})
}
