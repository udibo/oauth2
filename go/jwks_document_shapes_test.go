package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

type jwsFixture struct {
	Keys map[string]jose.JSONWebKey
	Sign []struct {
		Name, Key, Token string
		Header, Payload  json.RawMessage
	}
	Issuer, Audience string
	Now              int64
	Verify           json.RawMessage
}

func jwksReaderServing(t *testing.T, v jwsFixture, issuer string, serve func(w http.ResponseWriter, r *http.Request)) *oauth2.JWKSTokenReader {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(serve))
	t.Cleanup(srv.Close)
	o := oauth2.JWKSOptions{Issuer: v.Issuer, Audience: v.Audience, JWKSURL: srv.URL, AllowLoopbackHTTP: true, Clock: func() time.Time { return time.Unix(v.Now, 0) }, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil },
		User:   func(_ context.Context, id string) (oauth2.User, error) { return applicationUser{id: id}, nil },
	}}
	if issuer != "" {
		o.Issuer, o.JWKSURL = srv.URL+issuer, ""
	}
	reader, err := oauth2.NewJWKSTokenReader(o)
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestJWKSReaderSkipsKeysItCannotUseForVerifying(t *testing.T) {
	var v jwsFixture
	fixture(t, "jws", &v)
	row := v.Sign[1]
	key := v.Keys[row.Key]
	public := key.Public()
	encoded, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	withOps := func(ops any) map[string]any {
		copy := map[string]any{}
		for k, value := range members {
			copy[k] = value
		}
		copy["key_ops"] = ops
		return copy
	}
	for name, tc := range map[string]struct {
		keys     []any
		accepted bool
	}{
		"verify key after a malformed entry": {[]any{"not a key", withOps([]string{"verify"})}, true},
		"signing-only key":                   {[]any{withOps([]string{"sign"})}, false},
		"malformed key_ops":                  {[]any{withOps("verify")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			reader := jwksReaderServing(t, v, "", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"keys": tc.keys})
			})
			got, err := reader.GetToken(t.Context(), row.Token)
			if err != nil || (got != nil) != tc.accepted {
				t.Fatal(got, err)
			}
		})
	}
}

func TestJWKSReaderRefusesAnUnusableKeySet(t *testing.T) {
	var v jwsFixture
	fixture(t, "jws", &v)
	for name, body := range map[string]string{
		"empty key list":  `{"keys":[]}`,
		"keys not a list": `{"keys":"x"}`,
		"no keys member":  `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := jwksReaderServing(t, v, "", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			})
			if got, err := reader.GetToken(t.Context(), v.Sign[1].Token); err == nil || got != nil {
				t.Fatal(got, err)
			}
		})
	}
}

func TestJWKSReaderNeedsDiscoveryThatNamesTheIssuer(t *testing.T) {
	var v jwsFixture
	fixture(t, "jws", &v)
	reader := jwksReaderServing(t, v, "/tenant", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://someone-else.example", "jwks_uri": "https://someone-else.example/jwks"})
	})
	if got, err := reader.GetToken(t.Context(), v.Sign[1].Token); err == nil || got != nil {
		t.Fatal(got, err)
	}
}
