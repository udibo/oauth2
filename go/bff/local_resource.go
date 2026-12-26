package bff

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

func (h *Handler) csrfOK(r *http.Request) bool {
	values := r.Header.Values(h.opts.CSRF.Header)
	return len(values) == 1 && strings.TrimSpace(values[0]) != "" && (h.opts.CSRF.Value == "" || values[0] == h.opts.CSRF.Value)
}

func (h *Handler) withSessionToken(ctx context.Context, store SessionStore, cookie string, use func(*Session, *oauth2.ClientToken, bool) (*oauth2.ClientToken, error)) error {
	return store.WithRefreshLock(ctx, cookie, func(l SessionLease) error {
		session, err := l.Read(ctx)
		if err != nil {
			return err
		}
		if session == nil {
			return ErrSession
		}
		token := session.token()
		save := func(next *oauth2.ClientToken) error {
			updated := bundle(next)
			updated.IDToken = session.Tokens.IDToken
			session.Tokens = updated
			session.RefreshToken = next.RefreshToken
			session.UpdatedAt = h.opts.Clock().Truncate(time.Millisecond)
			return l.Update(ctx, *session)
		}
		now := h.opts.Clock()
		expired := oauth2.StoredExpired(now, token.ExpiresAt, 0)
		refresh := expired || !token.RefreshToken.IsEmpty() && oauth2.StoredExpired(now.Add(h.refreshSkew), token.ExpiresAt, 0)
		if refresh {
			if token.RefreshToken.IsEmpty() {
				return ErrSession
			}
			token, err = h.refreshSessionToken(ctx, session, token.RefreshToken.Expose())
			if err != nil {
				return refreshFailure(ctx, l, err)
			}
			if err = save(token); err != nil {
				return err
			}
		}
		next, err := use(session, token, refresh)
		if next != nil && next != token {
			if saveErr := save(next); saveErr != nil {
				return saveErr
			}
		}
		return refreshFailure(ctx, l, err)
	})
}

// AttachToken forwards explicit request credentials to next, or adds the
// current browser session's credential to a cloned request. Only mount it in
// front of a trusted handler that verifies the credential.
func (h *Handler) AttachToken(next http.Handler) http.Handler {
	if next == nil {
		panic("bff: missing downstream handler")
	}
	return h.attachToken(next, false)
}

type sessionCredentialKey struct{}

// Protect authenticates API calls using an explicit credential or the browser
// session. The application gets the verified oauth2.RequestToken in context.
// A session credential is never placed in the application's request headers.
func (h *Handler) Protect(options oauth2.ResourceServerOptions, next http.Handler) (http.Handler, error) {
	if next == nil {
		return nil, errors.New("missing protected handler")
	}
	guard, err := oauth2.NewResourceHandler(options, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if original, ok := r.Context().Value(sessionCredentialKey{}).(*http.Request); ok {
			r = original.WithContext(r.Context())
		}
		next.ServeHTTP(w, r)
	}))
	if err != nil {
		return nil, err
	}
	return h.attachToken(guard, true), nil
}

func (h *Handler) attachToken(next http.Handler, protect bool) http.Handler {
	origin, _ := url.Parse(h.opts.Origin)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) != 0 {
			next.ServeHTTP(w, r)
			return
		}
		cookie := h.readBrowserCookie(r, sessionCookie)
		if cookie == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !strings.EqualFold(r.Host, origin.Host) || r.URL.IsAbs() && (r.URL.Scheme != origin.Scheme || !strings.EqualFold(r.URL.Host, origin.Host)) || r.URL.User != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		origins := r.Header.Values("Origin")
		if r.Method != "GET" && r.Method != "HEAD" && (len(origins) != 1 || origins[0] != h.opts.Origin) {
			writeJSON(w, 403, map[string]string{"error": "forbidden_origin"})
			return
		}
		if !h.csrfOK(r) {
			writeJSON(w, 403, map[string]string{"error": "csrf_validation_failed"})
			return
		}
		ctx := r.Context()
		if protect {
			ctx = context.WithValue(ctx, sessionCredentialKey{}, r)
		}
		local := r.Clone(ctx)
		local.URL.Scheme, local.URL.Host, local.Host = origin.Scheme, origin.Host, origin.Host
		store := h.sessionStore(func(value string) { h.putCookie(w, sessionCookie, value, int(h.opts.SessionCookieMaxAge/time.Second)) })
		var signed *http.Request
		err := h.withSessionToken(ctx, store, cookie, func(_ *Session, token *oauth2.ClientToken, _ bool) (*oauth2.ClientToken, error) {
			var err error
			signed, err = h.opts.Client.AuthorizeResourceRequest(ctx, local, h.opts.Origin, token)
			return nil, err
		})
		if errors.Is(err, ErrSession) {
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			writeJSON(w, 503, map[string]string{"error": "temporarily_unavailable"})
			return
		}
		next.ServeHTTP(w, signed)
	})
}

// refreshSessionToken refreshes a session's credential, refusing a refreshed
// ID token that names another issuer or subject than the session's (OpenID
// Connect Core 1.0 §12.2).
func (h *Handler) refreshSessionToken(ctx context.Context, session *Session, refreshToken string) (*oauth2.ClientToken, error) {
	exchange, err := h.opts.Client.RefreshWithOptions(ctx, refreshToken, oauth2.RefreshExchangeOptions{IDToken: session.Tokens.IDToken})
	if err != nil {
		return nil, err
	}
	if !sameIDTokenPrincipal(session, exchange.Token.IDToken) {
		return nil, oauth2.ErrInvalidIDToken
	}
	return exchange.Token, nil
}
