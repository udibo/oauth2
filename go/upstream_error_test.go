package oauth2_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type failedTokenReader struct{ failure error }

func (r failedTokenReader) GetToken(context.Context, string) (*oauth2.Token, error) {
	return nil, r.failure
}

func TestUpstreamFailureBoundaries(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "foreign=credential")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"remote-sensitive","error_uri":"https://foreign.example/error"}`))
	}))
	defer endpoint.Close()
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: endpoint.URL, ClientID: "c", ClientSecret: "secret", AllowLoopbackHTTP: true, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ClientCredentialsToken(t.Context(), "")
	var remote *oauth2.Error
	if !errors.As(err, &remote) || !remote.IsUpstream() || remote.Code() != "invalid_grant" {
		t.Fatal("client lost upstream error")
	}
	local, err := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_grant", Message: "local-sensitive"})
	if err != nil {
		t.Fatal(err)
	}
	_, scopeErr := client.ClientCredentialsToken(t.Context(), "bad  scope")
	for name, cause := range map[string]error{"remote": remote, "locally detected client failure": scopeErr, "wrapped remote": fmt.Errorf("service: %w", remote), "wrapped local": fmt.Errorf("service: %w", local)} {
		t.Run(name, func(t *testing.T) {
			e := oauth2.ProtocolError(cause)
			if e.Code() != "server_error" || !errors.Is(e, cause) {
				t.Fatal("endpoint conversion lost private cause or trusted service error")
			}
			h := oauth2.BearerHandler(failedTokenReader{cause}, clock, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("accepted failing reader") }))
			r := httptest.NewRequest("GET", "https://resource.example/", nil)
			r.Header.Set("Authorization", "Bearer sample")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 500 || strings.Contains(w.Body.String(), "sensitive") || strings.Contains(w.Body.String(), "invalid_grant") || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("service failure escaped resource boundary", w.Code)
			}
		})
	}
	for _, format := range []oauth2.ErrorFormat{oauth2.OAuthFormat, oauth2.ProblemDetailsFormat} {
		w := httptest.NewRecorder()
		if err = remote.Write(w, format); err != nil || w.Code != 500 || strings.Contains(w.Body.String(), "remote-sensitive") {
			t.Fatal("upstream serialization", err, w.Code)
		}
	}
	for _, tc := range []struct {
		result oauth2.CodeExchange
		err    error
	}{
		{err: remote}, {err: fmt.Errorf("store: %w", remote)}, {result: oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: remote}},
	} {
		result, failure := oauth2.SettleCodeExchange(tc.result, tc.err)
		if result.Kind == oauth2.Refused || failure == nil || !errors.Is(failure, remote) || oauth2.ProtocolError(failure).Code() != "server_error" {
			t.Fatal("an upstream refusal spent a code")
		}
	}
	if oauth2.ProtocolError(local) != local {
		t.Fatal("lost directly returned local refusal")
	}
	result, err := oauth2.SettleCodeExchange(oauth2.CodeExchange{}, fmt.Errorf("adapter: %w", local))
	if err != nil || result.Kind != oauth2.Refused || result.Refusal != local {
		t.Fatal("lost local wrapped store refusal")
	}
}
