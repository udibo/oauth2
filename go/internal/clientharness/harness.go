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
	session          *oauth2.ClientSession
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
		Set, Advance        *int64
		Body                json.RawMessage
		Extra               map[string]string
		Issuer, URL, Method string
		Scope               oauth2.Scope
		ClientID            string                  `json:"client_id"`
		ClientSecret        oauth2.Secret           `json:"client_secret"`
		Redirect            string                  `json:"redirect_uri"`
		AuthMethod          oauth2.ClientAuthMethod `json:"token_endpoint_auth_method"`
		Hint                string                  `json:"token_type_hint"`
		AllowPrivateNetwork *bool                   `json:"allow_private_network"`
		DPoP                bool                    `json:"dpop"`
		TimeoutMS           int                     `json:"timeout_ms"`
		DeviceCode          string                  `json:"device_code"`
		Interval            int64                   `json:"interval"`
		Endpoints           *struct {
			Authorization, Token, JWKS string
			DeviceAuthorization        string `json:"device_authorization"`
		} `json:"endpoints"`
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
			h.session = nil
		case "configure":
			h.client, h.session = nil, nil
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
			options := oauth2.DirectClientOptions{DisallowPrivateNetwork: input.AllowPrivateNetwork != nil && !*input.AllowPrivateNetwork, DPoPKey: key, Issuer: input.Issuer, ClientID: input.ClientID, ClientSecret: input.ClientSecret, TokenEndpointAuthMethod: input.AuthMethod, Clock: func() time.Time { return time.Unix(h.seconds.Load(), 0) }, AllowLoopbackHTTP: true, HTTPClient: &http.Client{Timeout: time.Duration(input.TimeoutMS) * time.Millisecond}}
			if fixed := input.Endpoints; fixed != nil {
				options.AuthorizationEndpoint, options.TokenEndpoint, options.DeviceAuthorizationEndpoint = fixed.Authorization, fixed.Token, fixed.DeviceAuthorization
				options.IDTokenKeys = &oauth2.IDTokenKeySet{URL: fixed.JWKS}
			}
			h.client, err = oauth2.NewDirectClient(options)
			if err == nil {
				h.session = h.client.NewSession()
			}
			h.issuer = input.Issuer
			h.redirect = input.Redirect
		case "authorize":
			var target string
			target, err = h.session.Authorize(ctx, h.redirect, input.Scope, input.Extra)
			if err == nil {
				result = map[string]string{"url": target}
			}
		case "callback":
			_, err = h.session.Callback(ctx, input.URL)
		case "refresh":
			_, err = h.session.Refresh(ctx, input.Scope)
		case "device_authorize":
			var grant *oauth2.DeviceAuthorizationResponse
			grant, err = h.client.StartDeviceAuthorization(ctx, input.Scope)
			if err == nil {
				device := map[string]any{"device_code": grant.DeviceCode.Expose(), "user_code": grant.UserCode.Expose(), "verification_uri": grant.VerificationURI, "expires_in": int64(grant.ExpiresAt.Sub(time.Unix(h.seconds.Load(), 0)) / time.Second)}
				if !grant.VerificationURIComplete.IsEmpty() {
					device["verification_uri_complete"] = grant.VerificationURIComplete.Expose()
				}
				if grant.Interval > 0 {
					device["interval"] = int64(grant.Interval / time.Second)
				}
				result = device
			}
		case "device_poll":
			var token *oauth2.ClientToken
			token, err = h.client.PollDeviceToken(ctx, input.DeviceCode, oauth2.PollDeviceTokenOptions{Interval: time.Duration(input.Interval) * time.Second})
			if err == nil {
				result = map[string]string{"access_token": token.AccessToken.Expose(), "refresh_token": token.RefreshToken.Expose(), "token_type": token.TokenType}
			}
		case "logout":
			err = h.session.Logout(ctx)
			result = map[string]bool{"cleared": h.session.Token() == nil}
		case "revoke":
			token := h.session.Token()
			if token == nil {
				err = errors.New("missing token")
				break
			}
			value := token.AccessToken
			if input.Hint == "refresh_token" {
				value = token.RefreshToken
			}
			err = h.client.Revoke(ctx, value.Expose(), input.Hint)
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
			res, err = h.session.DoResource(ctx, req, h.issuer)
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
		token := h.session.Token()
		held := map[string]any{"access_token": token.AccessToken.Expose(), "refresh_token": token.RefreshToken.Expose(), "token_type": token.TokenType}
		if token.ExpiresAt != nil {
			held["expires_at"] = token.ExpiresAt.Unix()
		}
		result = held
	}
	_ = json.NewEncoder(w).Encode(result)
}
