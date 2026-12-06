package oauth2_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/udibo/oauth2/go"
)

type routeReader func(context.Context, string) (*oauth2.Token, error)

func (r routeReader) GetToken(ctx context.Context, v string) (*oauth2.Token, error) { return r(ctx, v) }

func TestCombinedReader(t *testing.T) {
	down := errors.New("JWKS unavailable")
	header := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) + ".payload.sig" }
	for _, tc := range []struct {
		value string
		types []string
		want  string
	}{
		{"opaque", nil, "opaque"}, {base64.URLEncoding.EncodeToString([]byte(`{"typ":"at+jwt"}`)) + ".payload.sig", nil, "jwt"}, {header(`{"typ":"JWT"}`), nil, "opaque"}, {header(`{}`), nil, "opaque"},
		{header(`{"typ":"APPLICATION/AT+JWT"}`), nil, "jwt"}, {header(`{"typ":"app-specific"}`), []string{"application/App-Specific"}, "jwt"},
		{header(`{"typ":"at+jwt","typ":"opaque"}`), nil, ""}, {header("not json"), nil, "opaque"},
	} {
		calls := ""
		r, err := oauth2.NewCombinedTokenReader(oauth2.CombinedTokenReaderOptions{
			JWT:           routeReader(func(context.Context, string) (*oauth2.Token, error) { calls += "jwt"; return nil, down }),
			Introspection: routeReader(func(context.Context, string) (*oauth2.Token, error) { calls += "opaque"; return nil, nil }), JWTTypes: tc.types,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.GetToken(t.Context(), tc.value)
		if got != nil || calls != tc.want || errors.Is(err, down) != (tc.want == "jwt") {
			t.Fatal(tc, calls, err)
		}
	}
}
