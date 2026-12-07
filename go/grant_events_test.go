package oauth2_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestBoundCodeReuseObserver(t *testing.T) {
	mem, sub, clock := memoryFixture(t)
	s, c, r := prepareExchange(t, &faultCodeStore{MemoryTokenStore: mem}, sub, clock)
	var events []oauth2.CodeReuseEvent
	g := oauth2.AuthorizationCodeGrant{OnReuse: func(_ context.Context, e oauth2.CodeReuseEvent) { events = append(events, e); panic("observer failed") }}
	if tok, err := g.Exchange(t.Context(), s, c, r); tok == nil || err != nil {
		t.Fatal(err)
	}
	verifier := r.Form.Get("code_verifier")
	r.Form.Set("code_verifier", "unrelated")
	if _, err := g.Exchange(t.Context(), s, c, r); err == nil || len(events) != 0 {
		t.Fatal("unbound replay reported")
	}
	r.Form.Set("code_verifier", verifier)
	if _, err := g.Exchange(t.Context(), s, c, r); err == nil || len(events) != 1 || events[0].CodeHash != fmt.Sprintf("%x", sha256.Sum256([]byte(r.Form.Get("code")))) || events[0].Client.ClientID() != "app" {
		t.Fatal("bound replay", events, err)
	}
}

func TestRefreshReuseAndRotatedRevocation(t *testing.T) {
	for _, useEndpoint := range []bool{false, true} {
		at := time.Unix(1000, 0)
		store, sub, clock := memoryFixtureAt(t, func() time.Time { return at })
		ctx := t.Context()
		old := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("first"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh-first"), FamilyID: "family"}}
		if err := store.Save(ctx, old); err != nil {
			t.Fatal(err)
		}
		next := old
		next.AccessToken = oauth2.MustSecret("second")
		next.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh-second"), FamilyID: "family"}
		if ok, err := store.Rotate(ctx, old.Refresh.Value.Expose(), next); !ok || err != nil {
			t.Fatal("rotate", err)
		}
		var events []oauth2.RefreshFamilyEvent
		observe := func(_ context.Context, e oauth2.RefreshFamilyEvent) {
			events = append(events, e)
			panic("observer failed")
		}
		s := oauth2.ServerServices{Clock: clock, Tokens: store, RefreshTokens: store, Clients: &browserClients{}}
		if useEndpoint {
			issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: s, OnRotatedOutRevocation: observe})
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"client_id": {"app"}, "token": {old.Refresh.Value.Expose()}, "token_type_hint": {"refresh_token"}}
			req := httptest.NewRequest("POST", "/revoke", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			issuer.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
		} else {
			g := oauth2.RefreshTokenGrant{ReplayGrace: time.Second, OnReuse: observe}
			c := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client}}
			r := oauth2.GrantRequest{Form: url.Values{"refresh_token": {old.Refresh.Value.Expose()}}}
			if _, err := g.Exchange(ctx, s, c, r); err == nil || len(events) != 0 {
				t.Fatal("replay within grace")
			}
			if live, err := store.GetRefreshToken(ctx, next.Refresh.Value.Expose()); live == nil || err != nil {
				t.Fatal("lost winning refresh token", err)
			}
			at = at.Add(2 * time.Second)
			if _, err := g.Exchange(ctx, s, c, r); err == nil {
				t.Fatal("accepted replay")
			}
		}
		if len(events) != 1 || !events[0].FamilyRevoked || events[0].FamilyID != "family" || events[0].Client.ClientID() != "app" || events[0].User.UserID() != sub.User.UserID() {
			t.Fatal("family event", events)
		}
		if live, err := store.GetRefreshToken(ctx, next.Refresh.Value.Expose()); live != nil || err != nil {
			t.Fatal("family remained active", err)
		}
	}
}
