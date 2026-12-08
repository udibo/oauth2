package oauth2_test

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

func TestJWSVectors(t *testing.T) {
	var v struct {
		Now              int64
		Issuer, Audience string
		Keys             map[string]jose.JSONWebKey
		Sign             []struct {
			Name, Key, Token string
			Header           struct{ Alg, Typ, Kid string }
			Payload          json.RawMessage
		}
		Verify []struct {
			Name, Key, Token string
			SignatureValid   bool `json:"signature_valid"`
			Accepted         bool
		}
	}
	fixture(t, "jws", &v)
	for _, row := range v.Sign {
		t.Run(row.Name, func(t *testing.T) {
			if row.Header.Alg != "RS256" || row.Header.Kid != v.Keys[row.Key].KeyID {
				t.Fatalf("sign row %s is not an RS256 row for its key", row.Name)
			}
			token, err := oauthcrypto.SignRS256(v.Keys[row.Key].Key.(*rsa.PrivateKey), row.Header.Typ, row.Header.Kid, row.Payload)
			if err != nil || token != row.Token {
				t.Fatalf("RS256 compact signature differed, err %v", err)
			}
		})
	}
	clock := func() time.Time { return time.Unix(v.Now, 0) }
	for _, row := range v.Verify {
		t.Run(row.Name, func(t *testing.T) {
			key := v.Keys[row.Key]
			public := key.Public()
			// Check the JWS layer separately from the RFC 9068 verifier.
			claims, err := oauth2.VerifyJWT(row.Token, public, oauth2.JWTVerificationOptions{Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			if valid := claims != nil; valid != row.SignatureValid {
				t.Fatalf("JWS acceptance %v, want %v", claims != nil, row.SignatureValid)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
			}))
			defer srv.Close()
			reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: v.Issuer, Audience: v.Audience, JWKSURL: srv.URL, AllowLoopbackHTTP: true, Clock: clock, ClockSkew: new(time.Duration(0)), Lookup: oauth2.ModelLookup{
				Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil },
				User:   func(_ context.Context, id string) (oauth2.User, error) { return applicationUser{id: id}, nil },
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.GetToken(t.Context(), row.Token)
			if err != nil || (got != nil) != row.Accepted {
				t.Fatalf("RFC 9068 acceptance %v, want %v, err %v", got != nil, row.Accepted, err)
			}
		})
	}
}

func TestJWKSLoadFailureAndRotation(t *testing.T) {
	var v struct {
		Keys map[string]jose.JSONWebKey
		Sign []struct {
			Name, Key, Token string
			// TestJWSVectors checks these; this test needs only the token.
			Header, Payload json.RawMessage
		}
		Issuer, Audience string
		Now              int64
		// TestJWSVectors replays these.
		Verify json.RawMessage
	}
	fixture(t, "jws", &v)
	k := v.Keys["rs256-a"]
	public := k.Public()
	var loads atomic.Int32
	var stall atomic.Bool
	entered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := loads.Add(1)
		if stall.CompareAndSwap(true, false) {
			close(entered)
			<-r.Context().Done()
			return
		}
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		keys := []jose.JSONWebKey{public}
		if n == 2 {
			other := v.Keys["es256-a"]
			keys = []jose.JSONWebKey{other.Public()}
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
	}))
	defer srv.Close()
	now := time.Unix(v.Now, 0)
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: v.Issuer, Audience: v.Audience, JWKSURL: srv.URL, Clock: func() time.Time { return now }, AllowLoopbackHTTP: true, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil }, User: func(_ context.Context, id string) (oauth2.User, error) { return applicationUser{id: id}, nil }}})
	if err != nil {
		t.Fatal(err)
	}
	token := v.Sign[1].Token
	if got, err := reader.GetToken(t.Context(), token); err == nil || got != nil {
		t.Fatal("masked JWKS outage")
	}
	for range 3 {
		if got, err := reader.GetToken(t.Context(), token); err != nil || got != nil {
			t.Fatal("accepted unknown key")
		}
	}
	if loads.Load() != 2 {
		t.Fatal("unknown key bypassed cache")
	}
	now = now.Add(30 * time.Second)
	stall.Store(true)
	abandoned, cancel := context.WithCancel(t.Context())
	go func() {
		<-entered
		cancel()
	}()
	if got, err := reader.GetToken(abandoned, token); err == nil || got != nil {
		t.Fatal("an abandoned refetch reported success", err)
	}
	if got, err := reader.GetToken(t.Context(), token); err != nil || got == nil {
		t.Fatal("missed rotated key after an abandoned refetch", err)
	}
	if loads.Load() != 4 {
		t.Fatal("rotated key load count", loads.Load())
	}
}
