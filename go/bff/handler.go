package bff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

const sessionCookie = "__Host-udibo-session"
const pendingCookie = "__Host-udibo-pending"

type Options struct {
	Client   *oauth2.DirectClient
	Sessions SessionStore
	// AuthRequests holds browser-bound PKCE records. Replicas must share an
	// atomic backend. A nil store uses a bounded process-local memory store.
	AuthRequests oauth2.AuthRequestStorage
	Clock        func() time.Time
	// Origin is the public HTTPS origin. ProxyBase optionally mounts /api/.
	Origin, Scope, ProxyBase string
	// ResolveUser supplies verified claims. An implementation may use the
	// issuer's UserInfo endpoint. Credentials never appear in /auth/session.
	ResolveUser func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error)
}
type Handler struct {
	opts           Options
	upstreamOrigin string
}

func New(o Options) (*Handler, error) {
	if o.Client == nil || o.Sessions == nil || o.Clock == nil {
		return nil, errors.New("missing BFF client, session store or clock")
	}
	u, err := url.Parse(o.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || o.Origin != "https://"+u.Host {
		return nil, errors.New("BFF requires a public HTTPS origin")
	}
	if o.AuthRequests == nil {
		o.AuthRequests, err = oauth2.NewMemoryAuthRequestStorage(o.Clock, 10000)
		if err != nil {
			return nil, err
		}
	}
	h := &Handler{opts: o}
	if o.ProxyBase != "" {
		up, err := url.Parse(o.ProxyBase)
		if err != nil || up.Scheme != "https" || up.Host == "" || up.User != nil || up.Fragment != "" {
			return nil, errors.New("BFF proxy requires a fixed HTTPS base")
		}
		h.upstreamOrigin = up.Scheme + "://" + up.Host
	}
	return h, nil
}
func readBrowserCookie(r *http.Request, name string) string {
	value, _ := CookieValue(strings.Join(r.Header.Values("Cookie"), "; "), name)
	return value
}
func putCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != "GET" && r.Method != "HEAD" {
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] != h.opts.Origin {
			writeJSON(w, 403, map[string]string{"error": "forbidden_origin"})
			return
		}
	}
	var err error
	switch {
	case r.URL.Path == "/auth/login" && (r.Method == "GET" || r.Method == "POST"):
		err = h.login(w, r)
	case r.URL.Path == "/auth/callback" && r.Method == "GET":
		err = h.callback(w, r)
	case r.URL.Path == "/auth/session" && r.Method == "GET":
		err = h.session(w, r)
	case r.URL.Path == "/auth/logout" && r.Method == "POST":
		err = h.logout(w, r)
	case r.URL.Path == "/auth/logout" && r.Method == "GET":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<form method="post"><button>Sign out</button></form>`)
	case h.opts.ProxyBase != "" && (r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")):
		switch r.Method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
			err = h.proxy(w, r)
		default:
			w.WriteHeader(405)
		}
	default:
		http.NotFound(w, r)
	}
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrSession) {
			status = 401
		} else if errors.Is(err, errRequest) {
			status = 400
		}
		writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
	}
}

var errRequest = errors.New("invalid browser request")

func browserBinding(pending, session string) string {
	// The fixed-length session digest also binds anonymous (empty) sessions.
	sessionHash := sha256.Sum256([]byte(session))
	return pending + "." + hex.EncodeToString(sessionHash[:])
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) error {
	pending := readBrowserCookie(r, pendingCookie)
	if pending == "" {
		pending = cookieID()
	}
	binding := browserBinding(pending, readBrowserCookie(r, sessionCookie))
	target, err := h.opts.Client.AuthorizeStored(r.Context(), h.opts.AuthRequests, binding, h.opts.Origin+"/auth/callback", h.opts.Scope)
	if err != nil {
		return err
	}
	putCookie(w, pendingCookie, pending, 600)
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) error {
	pending := readBrowserCookie(r, pendingCookie)
	if pending == "" {
		return errRequest
	}
	old := readBrowserCookie(r, sessionCookie)
	redirect := h.opts.Origin + "/auth/callback"
	token, err := h.opts.Client.CallbackStored(r.Context(), h.opts.AuthRequests, browserBinding(pending, old), redirect, redirect+"?"+r.URL.RawQuery)
	if err != nil {
		return errRequest
	}
	var user map[string]json.RawMessage
	if h.opts.ResolveUser != nil {
		user, err = h.opts.ResolveUser(r.Context(), token)
		if err != nil {
			return err
		}
	}
	now := h.opts.Clock().UnixMilli()
	s := Session{Tokens: bundle(token), RefreshToken: token.RefreshToken, User: user, CreatedAt: now, UpdatedAt: now}
	cookie, err := h.opts.Sessions.Create(r.Context(), s)
	if err != nil {
		return err
	}
	if old != "" && old != cookie {
		if err = h.opts.Sessions.Destroy(r.Context(), old); err != nil {
			_ = h.opts.Sessions.Destroy(context.WithoutCancel(r.Context()), cookie)
			return err
		}
	}
	putCookie(w, sessionCookie, cookie, 0)
	putCookie(w, pendingCookie, "", -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return nil
}
func bundle(t *oauth2.ClientToken) TokenBundle {
	b := TokenBundle{AccessToken: t.AccessToken, TokenType: t.TokenType, Scope: t.Scope, IDToken: t.IDToken}
	if t.ExpiresAt != nil {
		b.AccessTokenExpiresAt = new(t.ExpiresAt.UnixMilli())
	}
	return b
}
func (s Session) token() *oauth2.ClientToken {
	v := &oauth2.ClientToken{AccessToken: s.Tokens.AccessToken, TokenType: s.Tokens.TokenType, Scope: s.Tokens.Scope, IDToken: s.Tokens.IDToken, RefreshToken: s.RefreshToken}
	if s.Tokens.AccessTokenExpiresAt != nil {
		v.ExpiresAt = new(time.UnixMilli(*s.Tokens.AccessTokenExpiresAt))
	}
	return v
}
func (h *Handler) session(w http.ResponseWriter, r *http.Request) error {
	s, err := h.opts.Sessions.Read(r.Context(), readBrowserCookie(r, sessionCookie))
	if err != nil {
		return err
	}
	out := map[string]any{"isAuthenticated": s != nil, "user": nil, "sessionExpiresIn": nil, "logoutUrl": nil}
	if s != nil {
		out["user"] = s.User
		out["logoutUrl"] = "/auth/logout"
		if exp := s.Tokens.AccessTokenExpiresAt; exp != nil {
			out["sessionExpiresIn"] = max(0, math.Round((float64(*exp)-float64(h.opts.Clock().UnixMilli()))/1000))
		}
	}
	writeJSON(w, 200, out)
	return nil
}
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) error {
	cookie := readBrowserCookie(r, sessionCookie)
	var s *Session
	err := h.opts.Sessions.WithRefreshLock(r.Context(), cookie, func(lease SessionLease) error {
		var err error
		s, err = lease.Read(r.Context())
		if err != nil {
			return err
		}
		return lease.Destroy(r.Context())
	})
	if err != nil && !errors.Is(err, ErrSession) {
		return err
	}
	putCookie(w, sessionCookie, "", -1)
	putCookie(w, pendingCookie, "", -1)
	if s != nil {
		if s.RefreshToken != "" {
			err = h.opts.Client.Revoke(r.Context(), s.RefreshToken, "refresh_token")
		} else {
			err = h.opts.Client.Revoke(r.Context(), s.Tokens.AccessToken, "access_token")
		}
		if err != nil {
			return err
		}
	}
	w.WriteHeader(204)
	return nil
}
func (h *Handler) proxy(w http.ResponseWriter, r *http.Request) error {
	url, err := ResolveProxyURL(h.opts.ProxyBase, h.opts.Origin+r.URL.RequestURI(), "/api")
	if err != nil {
		return errRequest
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, url.String(), r.Body)
	if err != nil {
		return errRequest
	}
	for _, key := range []string{"Accept", "Content-Type", "If-None-Match", "If-Modified-Since"} {
		for _, v := range r.Header.Values(key) {
			out.Header.Add(key, v)
		}
	}
	var res *http.Response
	err = h.opts.Sessions.WithRefreshLock(r.Context(), readBrowserCookie(r, sessionCookie), func(lease SessionLease) error {
		s, err := lease.Read(r.Context())
		if err != nil {
			return err
		}
		if s == nil {
			return ErrSession
		}
		token := s.token()
		save := func(next *oauth2.ClientToken) error {
			s.Tokens = bundle(next)
			s.RefreshToken = next.RefreshToken
			s.UpdatedAt = h.opts.Clock().UnixMilli()
			return lease.Update(r.Context(), *s)
		}
		if oauth2.StoredExpired(h.opts.Clock(), token.ExpiresAt, 0) {
			if token.RefreshToken == "" {
				return ErrSession
			}
			token, err = h.opts.Client.Refresh(r.Context(), token.RefreshToken)
			if err != nil {
				return err
			}
			if err = save(token); err != nil {
				return err
			}
			res, err = h.opts.Client.DoResource(r.Context(), out, h.upstreamOrigin, token)
			return err
		}
		var next *oauth2.ClientToken
		res, next, err = h.opts.Client.DoResourceWithRefresh(r.Context(), out, h.upstreamOrigin, token)
		if next != nil && next != token {
			if saveErr := save(next); saveErr != nil {
				return saveErr
			}
		}
		return err
	})
	if res != nil {
		defer res.Body.Close()
	}
	if err != nil {
		return err
	}
	if res == nil || res.StatusCode >= 300 && res.StatusCode < 400 && res.StatusCode != 304 {
		return errors.New("upstream redirect")
	}
	for _, key := range []string{"Content-Type", "ETag", "Last-Modified"} {
		if v := res.Header.Get(key); v != "" {
			w.Header().Set(key, v)
		}
	}
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
	return nil
}
