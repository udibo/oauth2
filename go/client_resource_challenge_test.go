package oauth2_test

import (
	"bytes"
	"context"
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

func TestDoResourceWithRefreshFuncRetriesOnlyAfterTheCallersRefreshSucceeds(t *testing.T) {
	var seen []string
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	mux.HandleFunc("/resource", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") == "Bearer access" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), TokenEndpoint: srv.URL + "/token", Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	token := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), RefreshToken: oauth2.MustSecret("refresh"), TokenType: "Bearer"}
	rotated := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("rotated"), RefreshToken: oauth2.MustSecret("refresh-2"), TokenType: "Bearer"}
	refused := errors.New("refreshed ID token names another subject")

	t.Run("a refused refresh is returned and the request is not retried", func(t *testing.T) {
		seen = nil
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/resource", nil)
		res, next, err := c.DoResourceWithRefreshFunc(t.Context(), req, srv.URL, token, func(_ context.Context, refresh string) (*oauth2.ClientToken, error) {
			if refresh != "refresh" {
				t.Fatalf("refresh got %q", refresh)
			}
			return nil, refused
		})
		if !errors.Is(err, refused) || res != nil || next != token {
			t.Fatal("refused refresh was not returned with the original token", err)
		}
		if len(seen) != 1 {
			t.Fatalf("resource called %d times", len(seen))
		}
	})

	t.Run("a successful refresh retries with its token", func(t *testing.T) {
		seen = nil
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/resource", nil)
		res, next, err := c.DoResourceWithRefreshFunc(t.Context(), req, srv.URL, token, func(context.Context, string) (*oauth2.ClientToken, error) {
			return rotated, nil
		})
		if err != nil || res.StatusCode != http.StatusOK || next != rotated {
			t.Fatal("retry did not use the refreshed token", err)
		}
		res.Body.Close()
		if len(seen) != 2 || seen[1] != "Bearer rotated" {
			t.Fatalf("resource saw %v", seen)
		}
	})

	t.Run("a nil refresh function is refused with a marked error", func(t *testing.T) {
		seen = nil
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/resource", nil)
		_, next, err := c.DoResourceWithRefreshFunc(t.Context(), req, srv.URL, token, nil)
		var marked *oauth2.Error
		if !errors.As(err, &marked) || next != token || len(seen) != 0 {
			t.Fatal("nil refresh function was accepted", err)
		}
	})

	t.Run("a refresh that returns no token keeps the original and closes the retry body", func(t *testing.T) {
		seen = nil
		body := &closeTracker{Reader: bytes.NewReader([]byte("payload"))}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/resource", bytes.NewReader([]byte("payload")))
		req.GetBody = func() (io.ReadCloser, error) { return body, nil }
		res, next, err := c.DoResourceWithRefreshFunc(t.Context(), req, srv.URL, token, func(context.Context, string) (*oauth2.ClientToken, error) {
			return nil, nil
		})
		if err == nil || res != nil || next != token {
			t.Fatal("a nil refreshed token was accepted", err)
		}
		if len(seen) != 1 || !body.closed {
			t.Fatalf("resource calls %d, retry body closed %v", len(seen), body.closed)
		}
	})
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}
