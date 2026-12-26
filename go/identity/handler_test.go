package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go/identity"
)

type passwordAccounts struct {
	credential     identity.PasswordCredential
	hasher         identity.PBKDF2PasswordHasher
	resetRequested string
	spent          bool
}

func (a *passwordAccounts) SignUp(ctx context.Context, password string, profile map[string]json.RawMessage) (string, error) {
	if _, leak := profile["password"]; leak || string(profile["display"]) != `"Sam"` {
		return "", errors.New("bad signup profile")
	}
	var err error
	a.credential, err = a.hasher.Hash(ctx, password)
	return "user", err
}
func (a *passwordAccounts) SignIn(ctx context.Context, identifier, password string) (string, error) {
	ok, err := a.hasher.Verify(ctx, password, a.credential)
	if err == nil && ok && identifier == "sam" {
		return "user", nil
	}
	return "", err
}
func (a *passwordAccounts) RequestPasswordReset(_ context.Context, email string) error {
	a.resetRequested = email
	if email == "fault" {
		return errors.New("private backend failure")
	}
	return nil
}
func (*passwordAccounts) ResetPassword(_ context.Context, token, password string) (string, error) {
	if token == "issued" && password != "" {
		return "user", nil
	}
	return "", nil
}
func (a *passwordAccounts) VerifyEmail(_ context.Context, token, session string) (identity.VerifyEmailResult, error) {
	switch {
	case token == "stale":
		return identity.VerifyEmailResult{Status: identity.VerifyEmailExpired}, nil
	case a.spent || token != "issued":
		return identity.VerifyEmailResult{Status: identity.VerifyEmailInvalid}, nil
	case session == "":
		return identity.VerifyEmailResult{Status: identity.VerifyEmailSignInRequired}, nil
	case session != "user":
		return identity.VerifyEmailResult{Status: identity.VerifyEmailWrongAccount}, nil
	}
	a.spent = true
	return identity.VerifyEmailResult{Status: identity.VerifyEmailSuccess, UserID: session}, nil
}

func TestPasswordRoutes(t *testing.T) {
	const origin = "https://identity.example"
	var session string
	var established []string
	a := &passwordAccounts{hasher: identity.PBKDF2PasswordHasher{Iterations: 2}}
	o := identity.HandlerOptions{Origin: origin, MaxBodyBytes: 150, SessionUserID: func(context.Context, *http.Request) (string, error) { return session, nil },
		Authenticated: func(w http.ResponseWriter, _ *http.Request, user, action string) {
			established = append(established, user+"/"+action)
			w.WriteHeader(204)
		}}
	h, err := identity.NewHandler(a, o)
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, media, body string, headers http.Header, status int, code string) {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", media)
		for k, vs := range headers {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status || code != "" && !strings.Contains(w.Body.String(), code) || strings.Contains(w.Body.String(), "private backend") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	const j = "application/json"
	const form = "application/x-www-form-urlencoded"
	send("/signup", j, `{"password":"pw","display":"Sam"}`, http.Header{"Origin": {origin}}, 204, "")
	send("/signin", form, "identifier=sam&password=pw", nil, 204, "")
	send("/signin", form, "identifier=sam&password=bad", nil, 401, "invalid_credentials")
	send("/signin", form, "identifier=sam&password=pw", http.Header{"Origin": {"https://evil.example"}}, 403, "forbidden_origin")
	send("/signin", form, "identifier=sam&password=pw", http.Header{"Sec-Fetch-Site": {"cross-site"}}, 403, "forbidden_origin")
	send("/signin", form, "identifier=sam&password=pw", http.Header{"Origin": {origin, origin}}, 403, "forbidden_origin")
	send("/signin", j, `{"password":"bad","password":"pw"}`, nil, 400, "invalid_request")
	send("/signin", form, "password=bad&password=pw", nil, 400, "invalid_request")
	send("/signin", j, `{"password":["pw"]}`, nil, 400, "invalid_request")
	send("/signin", j, strings.Repeat("a", 151), nil, 413, "invalid_request")
	if strings.Join(established, ",") != "user/signUp,user/signIn" {
		t.Fatal(established)
	}
	send("/password/reset-request", form, "email=unknown", nil, 200, `"ok":true`)
	if a.resetRequested != "unknown" {
		t.Fatal("reset request not forwarded")
	}
	send("/password/reset-request", form, "email=fault", nil, 500, "server_error")
	send("/password/reset", form, "token=invalid&password=new", nil, 400, "invalid_token")
	send("/password/reset", form, "token=issued&password=new", nil, 200, `"ok":true`)
	send("/email/verify", form, "token=issued&userId=user", nil, 401, "sign_in_required")
	session = "other"
	send("/email/verify", form, "token=issued&userId=user", nil, 403, "wrong_account")
	session = "user"
	send("/email/verify", form, "token=issued", nil, 200, `"userId":"user"`)
	send("/email/verify", form, "token=issued", nil, 400, "token_invalid")
	send("/email/verify", form, "token=stale", nil, 400, "token_expired")
	h, err = identity.NewHandler(a, identity.HandlerOptions{Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/signup", "/signin", "/email/verify"} {
		send(path, j, "{}", nil, 404, "")
	}
}

func TestPasswordRoutePaths(t *testing.T) {
	a := new(passwordAccounts)
	o := identity.HandlerOptions{Origin: "https://app.example", Paths: identity.HandlerPaths{RequestPasswordReset: "/accounts/forgot"}}
	h, err := identity.NewHandler(a, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, origin string
		status       int
	}{{"/password/reset-request", o.Origin, 404}, {"/accounts/forgot", "https://other.example", 403}, {"/accounts/forgot", o.Origin, 200}} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(`{"email":"user@example.org"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
	o.Paths.SignIn = o.Paths.RequestPasswordReset
	if _, err := identity.NewHandler(a, o); err == nil {
		t.Fatal("duplicate route accepted")
	}
}
