package contracttest

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// AuthorizationCodes runs the shared authorization-code persistence and atomic
// claim cases. Each call to factory must return an isolated store and subject.
func AuthorizationCodes(t *testing.T, factory func(*testing.T) (oauth2.AuthorizationCodeStore, oauth2.GrantSubject, oauth2.Clock)) {
	for _, id := range []string{"preserves-actor-through-save", "save-get-round-trips-authorization", "get-returns-undefined-unknown-code", "get-finds-nothing-by-placeholder-code", "revoke-deletes-code-string", "revoke-returns-false-unknown-code", "revoke-answers-false-code-already", "revoke-claims-saved-code-exactly"} {
		t.Run("[contract:authorization-code-service/"+id+"]", func(t *testing.T) {
			s, sub, clock := factory(t)
			ctx := t.Context()
			code := oauth2.AuthorizationCode{Code: oauth2.MustSecret("example-code"), GrantSubject: sub, ExpiresAt: clock().Add(time.Minute), RedirectURI: "https://app.example/cb", Challenge: "abc", ChallengeMethod: "S256", Resource: "https://api.example", Nonce: "roundtrip"}
			get := func() *oauth2.AuthorizationCode {
				v, err := s.GetAuthorizationCode(ctx, code.Code.Expose())
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			consume := func() bool {
				ok, err := s.ConsumeAuthorizationCode(ctx, code.Code.Expose())
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			switch id {
			case "get-returns-undefined-unknown-code":
				if get() != nil {
					t.Fatal("unknown code resolved")
				}
				return
			case "get-finds-nothing-by-placeholder-code":
				if err := s.SaveAuthorizationCode(ctx, code); err != nil {
					t.Fatal(err)
				}
				if v, err := s.GetAuthorizationCode(ctx, oauth2.SecretPlaceholder); err != nil || v != nil {
					t.Fatal("placeholder resolved a code", err)
				}
				return
			case "revoke-returns-false-unknown-code":
				if consume() {
					t.Fatal("unknown code claimed")
				}
				return
			}
			if id == "preserves-actor-through-save" {
				code.Actor = &oauth2.Actor{Subject: "delegate", ClientID: "console", Actor: &oauth2.Actor{Subject: "agent", ClientID: "worker"}}
			}
			if err := s.SaveAuthorizationCode(ctx, code); err != nil {
				t.Fatal(err)
			}
			switch id {
			case "preserves-actor-through-save":
				got := get()
				if got == nil || !reflect.DeepEqual(got.Actor, code.Actor) {
					t.Fatal("store lost actor chain")
				}
			case "save-get-round-trips-authorization":
				got := get()
				if got == nil || !got.Code.Equal(code.Code) || !got.ExpiresAt.Equal(code.ExpiresAt) || got.RedirectURI != code.RedirectURI || got.Challenge != code.Challenge || got.ChallengeMethod != code.ChallengeMethod || got.Resource != code.Resource || got.Nonce != code.Nonce || !got.Scope.Equal(sub.Scope) || got.Client == nil || got.Client.ClientID() != sub.Client.ClientID() || got.User == nil || got.User.UserID() != sub.User.UserID() {
					t.Fatal("changed or missing authorization code fields")
				}
			case "revoke-deletes-code-string":
				if !consume() || get() != nil {
					t.Fatal("claimed code remained available")
				}
			case "revoke-answers-false-code-already":
				if !consume() || consume() {
					t.Fatal("code must be claimable exactly once")
				}
			case "revoke-claims-saved-code-exactly":
				var wg sync.WaitGroup
				const n = 16
				start := make(chan struct{})
				results := make(chan bool, n)
				for range n {
					wg.Go(func() {
						<-start
						ok, err := s.ConsumeAuthorizationCode(ctx, code.Code.Expose())
						if err != nil {
							t.Error(err)
						}
						results <- ok
					})
				}
				close(start)
				wg.Wait()
				close(results)
				claimed := 0
				for ok := range results {
					if ok {
						claimed++
					}
				}
				if claimed != 1 || get() != nil {
					t.Fatalf("concurrent claims: %d", claimed)
				}
			}
		})
	}
}

// DPoPAuthorizationCodes verifies storage for servers that accept DPoP proofs.
// Run it alongside AuthorizationCodes for each store used with DPoP.
func DPoPAuthorizationCodes(t *testing.T, factory func(*testing.T) (oauth2.AuthorizationCodeStore, oauth2.GrantSubject, oauth2.Clock)) {
	t.Run("[contract:authorization-code-service/preserves-dpop-jkt-through-save]", func(t *testing.T) {
		const thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
		store, subject, now := factory(t)
		code := oauth2.AuthorizationCode{Code: oauth2.MustSecret("bound-code"), GrantSubject: subject, ExpiresAt: now().Add(time.Minute), DPoPJKT: thumbprint}
		if err := store.SaveAuthorizationCode(t.Context(), code); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetAuthorizationCode(t.Context(), code.Code.Expose())
		if err != nil || got == nil || got.DPoPJKT != thumbprint {
			t.Fatal("code store lost DPoP binding", err)
		}
	})
}
