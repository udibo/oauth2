// Package clientharness serves the shared direct client control protocol.
package clientharness

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"time"

	"github.com/udibo/oauth2/go"
)

type Handler struct {
	seconds          atomic.Int64
	mu               sync.Mutex
	client           *oauth2.DirectClient
	issuer, redirect string
	pending          *oauth2.AuthorizationRequest
	token            *oauth2.ClientToken
}

func New() *Handler { h := new(Handler); h.seconds.Store(1767225600); return h }
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var input struct {
		Set, Advance               *int64
		Body                       json.RawMessage
		Extra                      map[string]string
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
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&input); err != nil {
		http.Error(w, "invalid harness input", 400)
		return
	}
	ctx := r.Context()
	var result any = map[string]any{}
	var err error
	command := strings.TrimPrefix(r.URL.Path, "/__conformance/client/")
	if command != "configure" && command != "reset" && command != "/__conformance/clock" && h.client == nil {
		err = errors.New("client not configured")
	} else {
		switch command {
		case "/__conformance/clock":
			if (input.Set == nil) == (input.Advance == nil) || input.Advance != nil && *input.Advance <= 0 {
				err = errors.New("invalid manual clock operation")
			} else if input.Set != nil {
				h.seconds.Store(*input.Set)
			} else {
				h.seconds.Add(*input.Advance)
			}
			result = map[string]int64{"now": h.seconds.Load()}

		case "reset":
			h.seconds.Store(1767225600)
			h.client = nil
			h.token = nil
			h.pending = nil
		case "configure":
			h.pending = nil
			h.token = nil
			if input.TimeoutMS < 0 || int64(input.TimeoutMS) > int64(time.Duration(1<<63-1)/time.Millisecond) {
				err = errors.New("invalid timeout")
				break
			}

			var key *oauth2.DPoPKey
			if input.DPoP {
				key, err = oauth2.NewDPoPKey()
				if err != nil {
					break
				}
			}
			h.client, err = oauth2.NewDirectClient(oauth2.DirectClientOptions{DisallowPrivateNetwork: input.AllowPrivateNetwork != nil && !*input.AllowPrivateNetwork, DPoPKey: key, Issuer: input.Issuer, ClientID: input.ClientID, ClientSecret: input.ClientSecret, TokenEndpointAuthMethod: input.AuthMethod, Clock: func() time.Time { return time.Unix(h.seconds.Load(), 0) }, AllowLoopbackHTTP: true, HTTPClient: &http.Client{Timeout: time.Duration(input.TimeoutMS) * time.Millisecond}})
			h.issuer = input.Issuer
			h.redirect = input.Redirect
		case "authorize":
			if h.client == nil {
				err = errors.New("missing client")
				break
			}
			h.pending, err = h.client.AuthorizeWithParams(ctx, h.redirect, input.Scope, input.Extra)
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
			next, err = h.client.RefreshWithScope(ctx, h.token.RefreshToken, input.Scope)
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
			var bodyReader io.Reader
			if len(input.Body) > 0 {
				var str string
				if json.Unmarshal(input.Body, &str) == nil {
					bodyReader = strings.NewReader(str)
				} else {
					bodyReader = bytes.NewReader(input.Body)
				}
			}
			req, err = http.NewRequestWithContext(ctx, input.Method, input.URL, bodyReader)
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
			data, readErr := io.ReadAll(io.LimitReader(res.Body, 65537))
			if readErr != nil {
				err = readErr
				break
			}
			if len(data) > 65536 {
				err = errors.New("resource response too large")
				break
			}
			media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
			if len(data) > 0 {
				if media == "application/json" || strings.HasSuffix(media, "+json") {
					err = json.Unmarshal(data, &body)
				} else {
					body = string(data)
				}
			}
			headers := map[string]any{}
			for k, v := range res.Header {
				if len(v) == 1 {
					headers[strings.ToLower(k)] = v[0]
				} else {
					headers[strings.ToLower(k)] = v
				}
			}
			result = map[string]any{"status": res.StatusCode, "body": body, "headers": headers}
		default:
			err = errors.New("unsupported harness command")
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := "client_error"
		var protocol *oauth2.Error
		// The harness reports locally refused connections and transport timeouts
		// as client_error while retaining OAuth codes from the issuer.
		var transport *url.Error
		if errors.As(err, &protocol) && !errors.As(err, &transport) {
			code = protocol.Code()
		}
		w.WriteHeader(400)
		result = map[string]string{"error": code, "error_description": "client operation failed"}
	} else if strings.HasSuffix(r.URL.Path, "/callback") || strings.HasSuffix(r.URL.Path, "/refresh") {
		result = map[string]string{"access_token": h.token.AccessToken, "refresh_token": h.token.RefreshToken, "token_type": h.token.TokenType}
	}
	_ = json.NewEncoder(w).Encode(result)
}
