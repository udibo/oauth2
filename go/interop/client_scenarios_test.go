//go:build interop

package interop_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type clientHarness struct {
	mu               sync.Mutex
	client           *oauth2.DirectClient
	issuer, redirect string
	pending          *oauth2.AuthorizationRequest
	token            *oauth2.ClientToken
}

func (h *clientHarness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var input struct {
		Issuer, Scope, URL, Method string
		ClientID                   string                  `json:"client_id"`
		ClientSecret               string                  `json:"client_secret"`
		Redirect                   string                  `json:"redirect_uri"`
		AuthMethod                 oauth2.ClientAuthMethod `json:"token_endpoint_auth_method"`
		Hint                       string                  `json:"token_type_hint"`
		AllowPrivateNetwork        *bool                   `json:"allow_private_network"`
		DPoP                       bool                    `json:"dpop"`
		TimeoutMS                  int                     `json:"timeout_ms"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "invalid harness input", 400)
		return
	}
	ctx := r.Context()
	var result any = map[string]any{}
	var err error
	switch strings.TrimPrefix(r.URL.Path, "/__conformance/client/") {
	case "reset":
		h.client = nil
		h.token = nil
		h.pending = nil
	case "configure":
		var key *oauth2.DPoPKey
		if input.DPoP {
			key, err = oauth2.NewDPoPKey()
			if err != nil {
				break
			}
		}
		h.client, err = oauth2.NewDirectClient(oauth2.DirectClientOptions{DisallowPrivateNetwork: input.AllowPrivateNetwork != nil && !*input.AllowPrivateNetwork, DPoPKey: key, Issuer: input.Issuer, ClientID: input.ClientID, ClientSecret: input.ClientSecret, TokenEndpointAuthMethod: input.AuthMethod, Clock: func() time.Time { return time.Unix(1767225600, 0) }, AllowLoopbackHTTP: true, HTTPClient: &http.Client{Timeout: time.Duration(input.TimeoutMS) * time.Millisecond}})
		h.issuer = input.Issuer
		h.redirect = input.Redirect
	case "authorize":
		if h.client == nil {
			err = errors.New("missing client")
			break
		}
		h.pending, err = h.client.Authorize(ctx, h.redirect, input.Scope)
		if err == nil {
			result = map[string]string{"url": h.pending.URL}
		}
	case "callback":
		h.token, err = h.pending.Callback(ctx, input.URL)
	case "refresh":
		if h.token == nil {
			err = errors.New("missing token")
			break
		}
		var next *oauth2.ClientToken
		next, err = h.client.Refresh(ctx, h.token.RefreshToken)
		if err == nil {
			h.token = next
		}
	case "revoke":
		if h.token == nil {
			err = errors.New("missing token")
			break
		}
		value := h.token.AccessToken
		if input.Hint == "refresh_token" {
			value = h.token.RefreshToken
		}
		err = h.client.Revoke(ctx, value, input.Hint)
	case "request":
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, input.Method, input.URL, nil)
		if err != nil {
			break
		}
		var res *http.Response
		res, h.token, err = h.client.DoResourceWithRefresh(ctx, req, h.issuer, h.token)
		if err != nil {
			break
		}
		defer res.Body.Close()
		var body any
		err = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&body)
		result = map[string]any{"status": res.StatusCode, "body": body}
	default:
		err = errors.New("unsupported harness command")
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := "client_error"
		var protocol *oauth2.Error
		if errors.As(err, &protocol) {
			code = protocol.Code()
		}
		w.WriteHeader(400)
		result = map[string]string{"error": code}
	} else if strings.HasSuffix(r.URL.Path, "/callback") || strings.HasSuffix(r.URL.Path, "/refresh") {
		result = map[string]string{"access_token": h.token.AccessToken, "refresh_token": h.token.RefreshToken, "token_type": h.token.TokenType}
	}
	_ = json.NewEncoder(w).Encode(result)
}

func TestSharedClient(t *testing.T) {
	server := httptest.NewServer(&clientHarness{})
	defer server.Close()
	reference := tsServer(t)
	for _, suite := range []struct{ name, pattern string }{
		{"client", `client\.`},
		{"cross", `cross\.(code-flow|dpop)\.`},
	} {
		t.Run(suite.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", suite.name, "--testNamePattern", suite.pattern)
			cmd.Dir = "../../conformance/runner"
			cmd.Env = append(os.Environ(), "CONFORMANCE_CLIENT_TARGET="+server.URL, "CONFORMANCE_TARGET="+reference, "CONFORMANCE_LANG=go")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", suite.name, err, out)
			}
		})
	}
}
