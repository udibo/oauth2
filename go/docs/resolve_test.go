package docs_test

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/udibo/oauth2/go/identity/external"
)

func TestResolveProfile(t *testing.T) {
	type key struct{ provider, subject string }
	type account struct {
		id       int
		verified bool
	}
	var mu sync.Mutex
	links := make(map[key]int)
	accounts := map[string]account{"owner@example.org": {1, true}, "pending@example.org": {2, false}}
	nextID := 3
	resolve := func(p external.Profile) int {
		k := key{p.Provider, p.Subject}
		mu.Lock()
		defer mu.Unlock()
		if user, ok := links[k]; ok {
			return user
		}
		a, found := accounts[p.Email]
		if found {
			if !p.EmailVerified || !a.verified {
				return 0
			}
		} else {
			a = account{nextID, p.EmailVerified}
			nextID++
			if p.Email != "" {
				accounts[p.Email] = a
			}
		}
		links[k] = a.id
		return a.id
	}
	ms := external.Profile{Provider: "microsoft", Subject: "tenant:object", Email: "owner@example.org",
		Raw: map[string]json.RawMessage{"xms_edov": []byte("true"), "email_verified": []byte("true")}}
	trusted := external.Profile{Provider: "google", Subject: ms.Subject, Email: "pending@example.org", EmailVerified: true}
	if resolve(ms) != 0 || resolve(trusted) != 0 {
		t.Fatal("unverified link")
	}
	trusted.Email = ms.Email
	if resolve(trusted) != 1 || resolve(ms) != 0 {
		t.Fatal("provider mismatch")
	}
	first := ms
	first.Email = ""
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- resolve(first) }()
	}
	a, b := <-results, <-results
	if a != 3 || b != a || resolve(ms) != a {
		t.Fatal("lost identity")
	}
	ms.Subject = "other"
	if resolve(ms) != 0 {
		t.Fatal("subject mismatch")
	}
}
