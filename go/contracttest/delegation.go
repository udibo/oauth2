package contracttest

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/udibo/oauth2/go"
)

// Delegation runs the shared token-exchange storage contract with a fresh
// adapter and a resolvable resource owner for each case.
func Delegation(t *testing.T, fresh func(*testing.T) (oauth2.TokenStore, oauth2.GrantSubject)) {
	hash := func(value string) string { sum := sha256.Sum256([]byte(value)); return hex.EncodeToString(sum[:]) }
	for _, id := range []string{"round-trips-nested-actor-chain", "leaves-token-saved-without-actor", "ends-exchanged-tokens-recursively-subject", "keeps-subject-exchanged-token-revoked"} {
		t.Run("[contract:token-exchange/"+id+"]", func(t *testing.T) {
			s, sub := fresh(t)
			ctx := t.Context()
			first := &oauth2.Actor{Subject: "first", ClientID: "one"}
			second := &oauth2.Actor{Subject: "second", ClientID: "two", Actor: first}
			type node struct {
				value, parent string
				actor         *oauth2.Actor
			}
			for _, n := range []node{{"parent", "", nil}, {"child", "parent", first}, {"grandchild", "child", second}} {
				tok := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, Actor: n.actor}, AccessToken: oauth2.MustSecret(n.value)}
				if n.parent != "" {
					tok.ExchangedFrom = hash(n.parent)
				}
				if err := s.Save(ctx, tok); err != nil {
					t.Fatal(err)
				}
			}
			lookup := func(value string) *oauth2.Token {
				t.Helper()
				tok, err := s.GetToken(ctx, value)
				if err != nil {
					t.Fatal(err)
				}
				return tok
			}
			switch id {
			case "round-trips-nested-actor-chain":
				got := lookup("grandchild")
				if got == nil || got.ExchangedFrom != hash("child") || !reflect.DeepEqual(got.Actor, second) {
					t.Fatal("lost actor chain or parent link")
				}
			case "leaves-token-saved-without-actor":
				got := lookup("parent")
				if got == nil || got.Actor != nil || got.ExchangedFrom != "" {
					t.Fatal("invented delegation")
				}
			default:
				key := "parent"
				if id == "keeps-subject-exchanged-token-revoked" {
					key = "child"
				}
				ok, err := s.Revoke(ctx, key, oauth2.AccessTokenHint)
				if err != nil || !ok {
					t.Fatalf("revocation failed: %v", err)
				}
				if (lookup("parent") != nil) != (key == "child") || lookup("child") != nil || lookup("grandchild") != nil {
					t.Fatal("wrong descendants survived revocation")
				}
			}
		})
	}
}
