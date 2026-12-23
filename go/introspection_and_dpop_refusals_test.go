package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestIntrospectionReaderRefusesUnusableAnswers(t *testing.T) {
	var answer atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer.Load().(string)))
	}))
	defer srv.Close()
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{IntrospectionEndpoint: srv.URL + "/introspect", ClientID: "api", ClientSecret: oauth2.MustSecret("s"), Clock: clock, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	lookupFailure := errors.New("directory down")
	lookup := oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			switch id {
			case "broken":
				return nil, lookupFailure
			case "gone":
				return nil, nil
			}
			return registeredClient(id), nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) {
			switch id {
			case "broken":
				return nil, lookupFailure
			case "gone":
				return nil, nil
			}
			return applicationUser{id: id}, nil
		},
	}
	r := &oauth2.IntrospectionTokenReader{Client: client, Lookup: lookup, Issuer: "https://issuer.example", Audience: "https://api.example"}
	live := `"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":"https://api.example","client_id":"app"`
	answer.Store(`{"active":true,"token_type":"Bearer","iss":"https://issuer.example","client_id":"app","sub":"u1","exp":2000,"nbf":900,"scope":"read","aud":["https://api.example","https://other.example"]}`)
	got, err := r.GetToken(t.Context(), "token")
	if err != nil || got == nil || got.User == nil || got.User.UserID() != "u1" || !got.Scope.Has("read") {
		t.Fatal("valid answer", got, err)
	}
	for name, body := range map[string]string{
		"inactive":           `{"active":false}`,
		"other token type":   `{"active":true,"token_type":"mac","iss":"https://issuer.example","aud":"https://api.example","client_id":"app"}`,
		"other issuer":       `{"active":true,"token_type":"Bearer","iss":"https://evil.example","aud":"https://api.example","client_id":"app"}`,
		"other audience":     `{"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":"https://other.example","client_id":"app"}`,
		"audience not array": `{"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":[1],"client_id":"app"}`,
		"expired":            `{` + live + `,"exp":999}`,
		"exp not a number":   `{` + live + `,"exp":"later"}`,
		"not yet valid":      `{` + live + `,"nbf":2000}`,
		"cnf not an object":  `{` + live + `,"cnf":"x"}`,
		"scope not a string": `{` + live + `,"scope":7}`,
		"invalid scope":      `{` + live + `,"scope":"a\"b"}`,
		"no client":          `{"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":"https://api.example"}`,
		"unknown client":     `{"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":"https://api.example","client_id":"gone"}`,
		"empty subject":      `{` + live + `,"sub":""}`,
		"unknown subject":    `{` + live + `,"sub":"gone"}`,
		"deep actor chain":   `{` + live + `,"act":{"sub":"a","act":{"sub":"b","act":{"sub":"c","act":{"sub":"d","act":{"sub":"e","act":{"sub":"f","act":{"sub":"g","act":{"sub":"h","act":{"sub":"i"}}}}}}}}}}`,
		"actor not object":   `{` + live + `,"act":"x"}`,
	} {
		answer.Store(body)
		if got, err := r.GetToken(t.Context(), "token"); got != nil || err != nil {
			t.Error(name, got, err)
		}
	}
	for name, body := range map[string]string{
		"client lookup fails": `{"active":true,"token_type":"Bearer","iss":"https://issuer.example","aud":"https://api.example","client_id":"broken"}`,
		"user lookup fails":   `{` + live + `,"sub":"broken"}`,
		"not JSON":            `nope`,
	} {
		answer.Store(body)
		if _, err := r.GetToken(t.Context(), "token"); err == nil {
			t.Error(name, "hidden")
		}
	}
	clientOnly := &oauth2.IntrospectionTokenReader{Client: client, Lookup: oauth2.ModelLookup{Client: lookup.Client}}
	answer.Store(`{` + live + `,"sub":"u1"}`)
	if got, err := clientOnly.GetToken(t.Context(), "token"); got != nil || err != nil {
		t.Error("user token without a user lookup", got, err)
	}
	for name, bad := range map[string]*oauth2.IntrospectionTokenReader{
		"no client":        {Lookup: lookup},
		"no lookup":        {Client: client},
		"negative timeout": {Client: client, Lookup: lookup, Timeout: -1},
		"negative limit":   {Client: client, Lookup: lookup, MaxResponseBytes: -1},
	} {
		if _, err := bad.GetToken(t.Context(), "token"); err == nil {
			t.Error(name, "accepted")
		}
	}
	if got, err := r.GetToken(t.Context(), oauth2.SecretPlaceholder); got != nil || err != nil {
		t.Error("placeholder introspected", got, err)
	}
}

func TestDPoPKeysAndVerifierRefuseBadInputs(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := oauth2.DPoPKeyFromPrivate(p384); err == nil {
		t.Error("P-384 key accepted")
	}
	if _, err := oauth2.DPoPKeyFromPrivate(nil); err == nil {
		t.Error("nil key accepted")
	}
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	var none *oauth2.DPoPKey
	for name, err := range map[string]error{
		"nil key":          second(none.Proof(clock, "GET", "https://api.example/", "", "")),
		"no clock":         second(key.Proof(nil, "GET", "https://api.example/", "", "")),
		"no method":        second(key.Proof(clock, "", "https://api.example/", "", "")),
		"ftp target":       second(key.Proof(clock, "GET", "ftp://api.example/", "", "")),
		"target with user": second(key.Proof(clock, "GET", "https://u@api.example/", "", "")),
		"backslash target": second(key.Proof(clock, "GET", `https://api.example\x`, "", "")),
	} {
		if err == nil {
			t.Error(name, "accepted")
		}
	}
	for _, target := range []string{"https://API.example:443", "http://[::1]:80/x", "http://127.0.0.1:8080/p?q#f"} {
		if _, err := key.Proof(clock, "GET", target, "", ""); err != nil {
			t.Error(target, err)
		}
	}
	replay := oauth2.NewMemoryDPoPReplayStore(clock)
	proof, _ := key.Proof(clock, "GET", "https://api.example/x", "", "")
	negative := -time.Second
	target := oauth2.DPoPProofTarget{Method: "GET", URL: "https://api.example/x"}
	for name, tc := range map[string]struct {
		v      oauth2.DPoPVerifier
		target oauth2.DPoPProofTarget
	}{
		"no clock":               {oauth2.DPoPVerifier{Replay: replay}, target},
		"no replay store":        {oauth2.DPoPVerifier{Clock: clock}, target},
		"negative max age":       {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Policy: oauth2.DPoPProofPolicy{MaxAge: &negative}}, target},
		"negative max future":    {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Policy: oauth2.DPoPProofPolicy{MaxFuture: &negative}}, target},
		"nonce without issuer":   {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Policy: oauth2.DPoPProofPolicy{NonceRequired: func(context.Context, oauth2.Client) (bool, error) { return true, nil }}}, target},
		"no method":              {oauth2.DPoPVerifier{Clock: clock, Replay: replay}, oauth2.DPoPProofTarget{URL: target.URL}},
		"bad target":             {oauth2.DPoPVerifier{Clock: clock, Replay: replay}, oauth2.DPoPProofTarget{Method: "GET", URL: "mailto:x"}},
		"nonce policy fails":     {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Nonce: func(context.Context, string) (bool, string, error) { return false, "", nil }, Policy: oauth2.DPoPProofPolicy{NonceRequired: func(context.Context, oauth2.Client) (bool, error) { return false, errors.New("policy down") }}}, target},
		"nonce provider fails":   {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Nonce: func(context.Context, string) (bool, string, error) { return false, "", errors.New("nonce down") }, Policy: oauth2.DPoPProofPolicy{NonceRequired: func(context.Context, oauth2.Client) (bool, error) { return true, nil }}}, target},
		"challenge with newline": {oauth2.DPoPVerifier{Clock: clock, Replay: replay, Nonce: func(context.Context, string) (bool, string, error) { return false, "a\nb", nil }, Policy: oauth2.DPoPProofPolicy{NonceRequired: func(context.Context, oauth2.Client) (bool, error) { return true, nil }}}, target},
	} {
		if _, err := tc.v.VerifyProof(t.Context(), proof, tc.target); err == nil {
			t.Error(name, "accepted")
		}
	}
}
