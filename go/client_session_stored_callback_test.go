package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func storedCallbackIssuer(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, err := keys.SignJWT("ES256", "JWT", map[string]any{"iss": srv.URL, "sub": "user", "aud": "app", "iat": 999, "exp": 1100})
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": id})
	})
	return srv
}

func TestClientSessionCallbackStoredResultCommitsToTheCredentialStore(t *testing.T) {
	srv := storedCallbackIssuer(t)
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	requests, err := oauth2.NewMemoryAuthRequestStorage(clock, 16)
	if err != nil {
		t.Fatal(err)
	}
	credentials := &oauth2.MemoryClientCredentialStore{}
	s, err := c.OpenSession(t.Context(), credentials, "browser")
	if err != nil {
		t.Fatal(err)
	}
	var events []oauth2.ClientEvent
	stop := s.Subscribe(func(e oauth2.ClientEvent) { events = append(events, e) })
	defer stop()
	const redirect = "https://app.example/callback"
	target, err := c.AuthorizeStoredWithOptions(t.Context(), requests, "browser", redirect, oauth2.StoredAuthorizationOptions{Scope: testScope(t, "openid")})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	callback := redirect + "?" + url.Values{"state": {u.Query().Get("state")}, "code": {"code"}}.Encode()

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.CallbackStoredResult(cancelled, requests, "browser", redirect, callback); err == nil {
		t.Fatal("callback ran on a cancelled context")
	}

	got, err := s.CallbackStoredResult(t.Context(), requests, "browser", redirect, callback)
	if err != nil || got.Token.AccessToken.Expose() != "access" {
		t.Fatal("stored callback", err)
	}
	if tok := s.Token(); tok == nil || tok.AccessToken.Expose() != "access" {
		t.Fatal("session did not keep the issued token")
	}
	if len(events) == 0 || events[len(events)-1].Kind != oauth2.ClientAuthenticated {
		t.Fatal("no authenticated event", events)
	}
	other, err := c.OpenSession(t.Context(), credentials, "browser")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := other.ReadToken(t.Context()); err != nil || tok == nil || tok.AccessToken.Expose() != "access" {
		t.Fatal("issued token was not committed to the store", err)
	}

	if _, err := s.CallbackStoredResult(t.Context(), requests, "browser", redirect, callback); err == nil {
		t.Fatal("replayed stored callback accepted")
	}

	dpop, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), Clock: clock, DPoPKey: dpop})
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := bound.OpenSession(t.Context(), credentials, "browser")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := keyed.ReadToken(t.Context()); err != nil || tok != nil {
		t.Fatal("a DPoP-bound client read a bearer login stored under another key", err)
	}
}

func TestMemoryClientCredentialStoreFencesReleasedAndWaitingLeases(t *testing.T) {
	store := &oauth2.MemoryClientCredentialStore{}
	key := oauth2.ClientCredentialKey{SessionID: "s", Issuer: "https://issuer.example", ClientID: "app"}
	held, err := store.Acquire(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	waiting, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := store.Acquire(waiting, key); err == nil {
		t.Fatal("second lease granted while the first is held")
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := held.Load(cancelled); err == nil {
		t.Fatal("load on a cancelled context")
	}
	if err := held.Replace(cancelled, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), TokenType: "Bearer"}); err == nil {
		t.Fatal("replace on a cancelled context")
	}
	held.Release()
	if _, err := held.Load(t.Context()); err == nil {
		t.Fatal("released lease still loads")
	}
	if err := held.Replace(t.Context(), nil); err == nil {
		t.Fatal("released lease still replaces")
	}
	again, err := store.Acquire(t.Context(), key)
	if err != nil {
		t.Fatal("lease not returned after release and a cancelled waiter", err)
	}
	if tok, err := again.Load(t.Context()); err != nil || tok != nil {
		t.Fatal("fresh row not empty", err)
	}
	again.Release()
}
