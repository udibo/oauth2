package oauth2_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDoResourceWithRefreshReadsChallengesOutsideQuotedStrings(t *testing.T) {
	var challenge atomic.Value
	var refreshes atomic.Int32
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", challenge.Load().(string))
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), TokenEndpoint: srv.URL + "/token", Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	token := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), RefreshToken: oauth2.MustSecret("refresh"), TokenType: "Bearer"}
	for _, tc := range []struct {
		name, header string
		refresh      bool
	}{
		{"escaped quote inside a description", `Bearer error_description="say \"hi\", error=invalid_token", error="insufficient_scope"`, false},
		{"unterminated quoted string", `Bearer error_description="open, error=invalid_token`, false},
		{"bare scheme before the bearer challenge", `Basic, Bearer error="invalid_token"`, true},
		{"error under another scheme", `Basic error="invalid_token", Bearer realm="api"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			challenge.Store(tc.header)
			before := refreshes.Load()
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/resource", bytes.NewReader([]byte("payload")))
			res, next, err := c.DoResourceWithRefresh(t.Context(), req, srv.URL, token)
			refreshed := refreshes.Load() != before
			if refreshed != tc.refresh {
				t.Fatalf("refresh attempted = %v", refreshed)
			}
			if next != token {
				t.Fatal("failed refresh replaced the token")
			}
			if tc.refresh {
				if err == nil || res != nil {
					t.Fatal("failed refresh did not surface its error")
				}
				return
			}
			if err != nil || res.StatusCode != http.StatusUnauthorized {
				t.Fatal("challenge without invalid_token was not passed through", err)
			}
			res.Body.Close()
		})
	}

	challenge.Store(`Bearer error="invalid_token"`)
	before := refreshes.Load()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/resource", bytes.NewReader([]byte("payload")))
	req.GetBody = func() (io.ReadCloser, error) { return nil, errors.New("body gone") }
	if _, next, err := c.DoResourceWithRefresh(t.Context(), req, srv.URL, token); err == nil || next != token {
		t.Fatal("unreplayable body was not reported", err)
	}
	if refreshes.Load() != before {
		t.Fatal("refreshed although the request could not be replayed")
	}
}

func TestDoResourceRefusesATokenOfTheWrongBinding(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), TokenEndpoint: srv.URL + "/token", Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/resource", nil)
	if _, err := c.DoResource(t.Context(), req, srv.URL, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), TokenType: "DPoP"}); err == nil {
		t.Fatal("DPoP token sent from a client without a DPoP key")
	}
}
