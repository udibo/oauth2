package identity

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go/internal/formurl"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/udibo/oauth2/go/internal/jsonobject"
	"github.com/udibo/oauth2/go/internal/requesthost"
)

// PasswordAccounts connects the browser routes to the application's account
// and delivery services. Return a stable nonempty user ID on authentication,
// or an empty ID for rejected sign-in. Reset requests must reveal nothing about
// whether the account exists. ResetPassword must consume its token atomically
// and return the reset account's ID, or "" for a refused token.
// VerifyEmail must validate purpose, expiry and session ownership before
// atomically spending its token, answering a refused link with its status.
// SignUp receives every submitted field except password, straight from the
// request: copy only the profile fields a visitor may set, never a role, a
// verified flag or another field your application trusts.
type PasswordAccounts interface {
	SignUp(ctx context.Context, password string, profile map[string]json.RawMessage) (string, error)
	SignIn(ctx context.Context, identifier, password string) (string, error)
	RequestPasswordReset(ctx context.Context, email string) error
	ResetPassword(ctx context.Context, token, password string) (string, error)
	VerifyEmail(ctx context.Context, token, sessionUserID string) (VerifyEmailResult, error)
}

// AccountError carries a public identity code and an optional diagnostic cause.
// HTTP responses expose only recognized codes and the retry interval.
type AccountError struct {
	Code       string
	RetryAfter time.Duration
	Message    string
	Cause      error
}

// Error returns Message, or Code when Message is empty.
func (e *AccountError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// Unwrap returns the diagnostic cause.
func (e *AccountError) Unwrap() error { return e.Cause }

// HTTPStatus returns the protocol status, or 500 for an unknown code.
func (e *AccountError) HTTPStatus() int {
	if status, ok := accountStatus[e.Code]; ok {
		return status
	}
	return http.StatusInternalServerError
}

// HandlerPaths supplies origin-relative routes. Omitted fields use the standard paths.
type HandlerPaths struct {
	SignUp, SignIn, RequestPasswordReset, ResetPassword, VerifyEmail string
}

func (p HandlerPaths) routes(o HandlerOptions) (map[string]string, error) {
	routes := map[string]string{}
	seen := map[string]bool{}
	for _, route := range []struct {
		path, defaultPath string
		enabled           bool
	}{
		{p.SignUp, "/signup", o.Authenticated != nil}, {p.SignIn, "/signin", o.Authenticated != nil},
		{p.RequestPasswordReset, "/password/reset-request", true}, {p.ResetPassword, "/password/reset", true},
		{p.VerifyEmail, "/email/verify", o.SessionUserID != nil},
	} {
		name := route.path
		if name == "" {
			name = route.defaultPath
		}
		u, err := url.ParseRequestURI(name)
		if err != nil || u.Path != name || u.EscapedPath() != name || !strings.HasPrefix(name, "/") || strings.ContainsAny(name, "?#\\") || path.Clean(name) != name || seen[name] {
			return nil, errors.New("invalid or duplicate identity route")
		}
		seen[name] = true
		if route.enabled {
			routes[name] = route.defaultPath
		}
	}
	return routes, nil
}

// HandlerOptions configures the browser account routes served by NewHandler.
type HandlerOptions struct {
	Paths HandlerPaths
	// RateLimit can enforce a per-route or network-key limit before the
	// handler reads credentials. Applications select the key from trusted
	// request data and can use DefaultRateLimiter.Require.
	RateLimit func(context.Context, *http.Request) error
	// Origin is the public browser origin of these routes, including behind a proxy.
	Origin         string
	AllowedOrigins []string
	MaxBodyBytes   int64
	// Authenticated creates or rotates the browser session after successful login.
	Authenticated func(http.ResponseWriter, *http.Request, string, string)
	SessionUserID func(context.Context, *http.Request) (string, error)
}

var accountStatus = map[string]int{
	"invalid_credentials": 401, "invalid_token": 400, "rate_limited": 429, "weak_password": 422,
	"mfa_already_enrolled": 409, "mfa_not_enrolled": 409, "passkey_limit_reached": 409, "passkey_not_registered": 409, "forbidden_origin": 403, "identifier_taken": 409, "email_not_verified": 403, "captcha_failed": 403,
}

func verifyEmailAnswer(w http.ResponseWriter, session string, result VerifyEmailResult) {
	switch result.Status {
	case VerifyEmailSuccess:
		if session == "" || result.UserID != session {
			accountFailure(w, 500, "server_error")
			return
		}
		accountJSON(w, 200, map[string]any{"ok": true, "userId": result.UserID})
	case VerifyEmailSignInRequired:
		accountFailure(w, 401, "sign_in_required")
	case VerifyEmailWrongAccount:
		accountFailure(w, 403, "wrong_account")
	case VerifyEmailExpired:
		accountFailure(w, 400, "token_expired")
	case VerifyEmailInvalid:
		accountFailure(w, 400, "token_invalid")
	default:
		accountFailure(w, 500, "server_error")
	}
}

func accountJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func accountFailure(w http.ResponseWriter, status int, code string) {
	accountJSON(w, status, map[string]string{"error": code})
}
func publicAccountError(w http.ResponseWriter, err error) {
	if e, ok := err.(*AccountError); ok {
		if status := e.HTTPStatus(); status != http.StatusInternalServerError {
			if e.Code == "rate_limited" && e.RetryAfter > 0 {
				seconds := 1 + (e.RetryAfter-1)/time.Second
				w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
			}
			accountFailure(w, status, e.Code)
			return
		}
	}
	accountFailure(w, 500, "server_error")
}

// NewHandler mounts the password identity routes. Signup and signin require
// Authenticated; email verification requires SessionUserID. Mount under a
// prefix with http.StripPrefix when the application uses a different base.
func NewHandler(accounts PasswordAccounts, o HandlerOptions) (http.Handler, error) {
	if accounts == nil || o.MaxBodyBytes < 0 {
		return nil, errors.New("invalid password identity handler options")
	}
	if o.MaxBodyBytes == 0 {
		o.MaxBodyBytes = 65536
	}
	origins := map[string]bool{}
	for _, raw := range append([]string{o.Origin}, o.AllowedOrigins...) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || raw != u.Scheme+"://"+u.Host {
			return nil, errors.New("invalid browser origin")
		}
		origins[raw] = true
	}
	routes, err := o.Paths.routes(o)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		route := routes[r.URL.EscapedPath()]
		if route == "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			accountFailure(w, 405, "invalid_request")
			return
		}
		if requesthost.EndsInDot(r.Host) {
			accountFailure(w, 400, "invalid_request")
			return
		}
		origin, site := r.Header.Values("Origin"), r.Header.Values("Sec-Fetch-Site")
		if len(origin) > 1 || len(site) > 1 || len(origin) == 1 && !origins[origin[0]] ||
			len(origin) == 0 && len(site) == 1 && site[0] != "none" && site[0] != "same-origin" {
			accountFailure(w, 403, "forbidden_origin")
			return
		}
		if o.RateLimit != nil {
			if err := o.RateLimit(r.Context(), r); err != nil {
				publicAccountError(w, err)
				return
			}
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, o.MaxBodyBytes))
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				accountFailure(w, 413, "invalid_request")
			} else {
				accountFailure(w, 400, "invalid_request")
			}
			return
		}
		fields, err := accountFields(r.Header.Get("Content-Type"), body)
		if err != nil {
			accountFailure(w, 400, "invalid_request")
			return
		}
		input := map[string]string{}
		for _, key := range []string{"password", "identifier", "email", "token"} {
			if value, ok := fields[key]; ok {
				var text *string
				if json.Unmarshal(value, &text) != nil || text == nil {
					accountFailure(w, 400, "invalid_request")
					return
				}
				input[key] = *text
			}
		}
		ctx := r.Context()
		switch route {
		case "/signup", "/signin":
			var id, action string
			if route == "/signup" {
				if input["password"] == "" {
					accountFailure(w, 400, "invalid_request")
					return
				}
				delete(fields, "password")
				action = "signUp"
				id, err = accounts.SignUp(ctx, input["password"], fields)
			} else {
				action = "signIn"
				id, err = accounts.SignIn(ctx, input["identifier"], input["password"])
			}
			if err == nil && id != "" {
				o.Authenticated(w, r, id, action)
				return
			}
			if err == nil && action == "signIn" {
				accountFailure(w, 401, "invalid_credentials")
				return
			}
			if err == nil {
				err = errors.New("missing signup account")
			}
		case "/password/reset-request":
			err = accounts.RequestPasswordReset(ctx, input["email"])
		case "/password/reset":
			var id string
			id, err = accounts.ResetPassword(ctx, input["token"], input["password"])
			if err == nil && id == "" {
				accountFailure(w, 400, "invalid_token")
				return
			}
		case "/email/verify":
			var session string
			var result VerifyEmailResult
			session, err = o.SessionUserID(ctx, r)
			if err == nil {
				result, err = accounts.VerifyEmail(ctx, input["token"], session)
			}
			if err == nil {
				verifyEmailAnswer(w, session, result)
				return
			}
		}
		if err != nil {
			publicAccountError(w, err)
			return
		}
		accountJSON(w, 200, map[string]bool{"ok": true})
	}), nil
}

func accountFields(contentType string, body []byte) (map[string]json.RawMessage, error) {
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	switch media {
	case "application/json":
		return jsonobject.Decode(body)
	case "application/x-www-form-urlencoded":
		form := formurl.Values(string(body))
		fields := make(map[string]json.RawMessage, len(form))
		for k, v := range form {
			if len(v) != 1 {
				return nil, errors.New("repeated form field")
			}
			fields[k], _ = json.Marshal(v[0])
		}
		return fields, nil
	default:
		return nil, errors.New("unsupported identity request body")
	}
}
