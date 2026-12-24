package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/internal/requesthost"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// BrowserSession supplies an opaque per-browser binding from the application's
// authenticated session or pre-login state. For registration the host must
// authorize enrollment and identify the account. Authentication can be
// discoverable (empty User.ID) or bound to an existing account.
type BrowserSession struct {
	Binding string
	User    User
}

// HandlerOptions configures the passkey routes. Session is required and must
// return the browser's binding and, when signed in, its user.
type HandlerOptions struct {
	// AnonymousRateKey selects a trusted rate bucket for discoverable assertions.
	// With a service Limiter it throttles anonymous ceremony starts and
	// finishes, each in its own bucket.
	AnonymousRateKey func(*http.Request) string
	Session          func(context.Context, *http.Request, bool) (BrowserSession, error)
	Authenticated    func(http.ResponseWriter, *http.Request, Verification)
}

// Handler exposes POST /register/start, /register/finish, /authenticate/start
// and /authenticate/finish. The host owns the session cookie and its rotation.
func (s *Service) Handler(o HandlerOptions) (http.Handler, error) {
	if o.Session == nil || o.Authenticated == nil {
		return nil, errors.New("passkey handler requires session and authentication callbacks")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "passkey_request_failed"})
		}
		registration := false
		switch r.URL.Path {
		case "/register/start", "/register/finish":
			registration = true
		case "/authenticate/start", "/authenticate/finish":
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(405)
			return
		}
		if requesthost.EndsInDot(r.Host) {
			fail(400)
			return
		}
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || !slices.Contains(s.origins, origins[0]) {
			fail(403)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			fail(415)
			return
		}
		var in struct {
			CeremonyID string          `json:"ceremonyId"`
			Name       string          `json:"name"`
			Response   json.RawMessage `json:"response"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 196608))
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			fail(400)
			return
		}
		session, err := o.Session(r.Context(), r, registration)
		if err != nil {
			fail(500)
			return
		}
		if session.Binding == "" || registration && session.User.ID == "" {
			fail(401)
			return
		}
		var result any
		switch r.URL.Path {
		case "/register/start":
			result, err = s.BeginRegistration(r.Context(), session.Binding, session.User)
		case "/authenticate/start":
			if session.User.ID == "" && o.AnonymousRateKey != nil {
				err = s.admitAnonymousStart(r.Context(), o.AnonymousRateKey(r))
			}
			if err == nil {
				result, err = s.BeginAuthentication(r.Context(), session.Binding, session.User.ID)
			}
		case "/register/finish":
			var reply RegistrationResponse
			// Consume the ceremony even if an inner response is malformed.
			if json.Unmarshal(in.Response, &reply) != nil {
				reply = RegistrationResponse{}
			}
			result, err = s.FinishRegistration(r.Context(), in.CeremonyID, session.Binding, session.User.ID, in.Name, reply)
		case "/authenticate/finish":
			var v *Verification
			key := ""
			if session.User.ID == "" && o.AnonymousRateKey != nil {
				key = o.AnonymousRateKey(r)
			}
			v, err = s.FinishAuthenticationWithKey(r.Context(), in.CeremonyID, session.Binding, session.User.ID, in.Response, key)
			if err == nil {
				o.Authenticated(w, r, *v)
				return
			}
		}
		if err != nil {
			if limited, ok := err.(*identity.AccountError); ok && limited.Code == "rate_limited" {
				if limited.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.FormatInt(int64(1+(limited.RetryAfter-1)/time.Second), 10))
				}
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "rate_limited"})
			} else if errors.Is(err, ErrInvalid) || errors.Is(err, ErrExpired) || errors.Is(err, ErrReplay) || errors.Is(err, ErrLimit) || errors.Is(err, ErrNotRegistered) {
				fail(400)
			} else {
				fail(500)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	}), nil
}

// admitAnonymousStart spends one attempt from the start bucket, so anonymous
// callers cannot fill the challenge store without bound.
func (s *Service) admitAnonymousStart(ctx context.Context, key string) error {
	if key == "" || s.opts.Limiter == nil {
		return nil
	}
	state, err := s.opts.Limiter.Check(ctx, "start:"+key)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !state.Allowed {
		s.emit(ctx, Event{Type: "passkey.verify.rate_limited"})
		if !s.opts.LogOnly {
			return &identity.AccountError{Code: "rate_limited", RetryAfter: state.RetryAfter, Cause: err}
		}
	}
	return nil
}
