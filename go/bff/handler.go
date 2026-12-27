package bff

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/requesthost"
	"github.com/udibo/oauth2/go/internal/textlen"
)

// DefaultSessionMaxAge is the lifetime of the browser session cookie.
const DefaultSessionMaxAge = 14 * 24 * time.Hour

const sessionCookie = "__Host-oauth2_session"

// maxRecordedSessionIDLength counts UTF-16 code units (spec/text.yaml length-units).
const maxRecordedSessionIDLength = 512

const pendingCookie = "__Host-oauth2_login_state"

// Options configures a BFF Handler. Choose exactly one place for pending
// sign-ins: ResolveAuthRequests, AuthRequests or EncryptedCookies.
type Options struct {
	Cookie BrowserCookieOptions
	// ResolveAuthRequests selects a shared atomic store for login and callback.
	// Configure one of this callback, AuthRequests, or EncryptedCookies.
	ResolveAuthRequests func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error)
	// LoginOptions supplies application-selected scope, extra parameters and max_age.
	LoginOptions func(context.Context, *http.Request) (oauth2.StoredAuthorizationOptions, error)
	// OnCallbackError can render or redirect after a refused sign-in.
	OnCallbackError func(http.ResponseWriter, *http.Request, CallbackError)
	Proxy           ProxyOptions
	Paths           Paths
	CSRF            CSRFOptions
	Client          *oauth2.DirectClient
	Sessions        SessionStore
	// SharedSessions attaches OAuth credentials to a session authenticated by
	// the application. The application rotates its session ID at sign-in.
	SharedSessions SharedSessionStore
	// EncryptedCookies selects encrypted session and sign-in cookies in place of
	// Sessions and AuthRequests. Back-channel logout requires stateful sessions.
	EncryptedCookies *EncryptedCookieOptions
	// AuthRequests holds browser-bound PKCE records. Replicas must share an
	// atomic backend. A nil store uses a bounded process-local memory store.
	AuthRequests oauth2.AuthRequestStorage
	Clock        func() time.Time
	// Origin is the public HTTPS origin. ProxyBase optionally mounts /api/.
	Origin, ProxyBase string
	Scope             oauth2.Scope
	// DefaultReturnTo is a path on Origin after sign-in or logout. It defaults to /.
	DefaultReturnTo string
	// MaxReturnToLength counts UTF-16 code units and defaults to 2048.
	MaxReturnToLength *int
	// RPInitiatedLogout redirects a signed-out browser to the issuer's advertised end-session endpoint.
	RPInitiatedLogout bool
	// BackchannelLogout mounts the OIDC issuer logout receiver when configured.
	BackchannelLogout *BackchannelLogoutOptions
	// SessionCookieSameSite defaults to Lax. The pending login cookie always uses Lax.
	SessionCookieSameSite http.SameSite
	// InsecureLoopbackCookies allows unprefixed cookies without Secure on a
	// local HTTP development origin. It requires AllowLoopbackHTTP.
	InsecureLoopbackCookies bool
	// AllowLoopbackHTTP permits plaintext only on literal loopback addresses.
	AllowLoopbackHTTP bool
	// RefreshSkew defaults to 30 seconds. An explicit zero refreshes at expiry.
	RefreshSkew *time.Duration
	// SessionCookieMaxAge defaults to 14 days. Set the session store lifetime
	// independently to the maximum age it should accept on the server.
	SessionCookieMaxAge time.Duration
	// ResolveUser supplies verified claims. An implementation may use the
	// issuer's UserInfo endpoint. Credentials never appear in /auth/session.
	ResolveUser func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error)
}

// Handler is the backend-for-frontend: it signs browsers in with the
// authorization code flow, keeps tokens on the server and proxies resource
// requests. Create one with New.
type Handler struct {
	opts           Options
	upstreamOrigin string
	proxyBase      *url.URL
	proxyHeaders   map[string]bool
	refreshSkew    time.Duration
	cookieRequests *cookieRequests
}

func allowedTransport(u *url.URL, loopback bool) bool {
	if u.Scheme == "https" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return loopback && u.Scheme == "http" && err == nil && ip.IsLoopback()
}

// New checks o and returns a Handler.
func New(o Options) (*Handler, error) {
	if err := o.Paths.resolve(); err != nil {
		return nil, err
	}
	if err := o.CSRF.resolve(); err != nil {
		return nil, err
	}
	if o.ResolveAuthRequests != nil && (o.AuthRequests != nil || o.EncryptedCookies != nil) {
		return nil, errors.New("ambiguous sign-in request storage")
	}
	if o.SharedSessions != nil {
		if o.Sessions != nil || o.EncryptedCookies != nil {
			return nil, errors.New("choose one BFF session store")
		}
		o.Sessions = o.SharedSessions
	}
	if config := o.EncryptedCookies; config != nil {
		if config.Keys == nil || config.Uses == nil || o.Sessions != nil || o.AuthRequests != nil || o.BackchannelLogout != nil {
			return nil, errors.New("encrypted cookies require keys and a use coordinator, and own the session and request stores")
		}
		o.EncryptedCookies = new(*config)
	}
	if o.Client == nil || o.Sessions == nil && o.EncryptedCookies == nil || o.Clock == nil {
		return nil, errors.New("missing BFF client, session store or clock")
	}
	if ttl := o.Client.AuthRequestLifetime(); ttl > time.Duration(1<<31-1)*time.Second {
		return nil, errors.New("pending request lifetime exceeds cookie range")
	}
	u, err := url.Parse(o.Origin)
	if err != nil || !(allowedTransport(u, o.AllowLoopbackHTTP) || o.AllowLoopbackHTTP && u.Scheme == "http" && strings.EqualFold(u.Hostname(), "localhost")) || u.Hostname() == "" || u.User != nil || o.Origin != u.Scheme+"://"+u.Host {
		return nil, errors.New("BFF requires a public HTTPS origin")
	}
	if err := o.Cookie.resolve(u.Hostname(), !o.InsecureLoopbackCookies); err != nil {
		return nil, err
	}
	switch o.SessionCookieSameSite {
	case 0, http.SameSiteDefaultMode:
		o.SessionCookieSameSite = http.SameSiteLaxMode
	case http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
	default:
		return nil, errors.New("invalid session cookie SameSite")
	}
	if o.InsecureLoopbackCookies && (!o.AllowLoopbackHTTP || u.Scheme != "http" || o.SessionCookieSameSite == http.SameSiteNoneMode) {
		return nil, errors.New("insecure cookies require a local HTTP origin and Lax or Strict SameSite")
	}
	if o.BackchannelLogout != nil {
		config := *o.BackchannelLogout
		if config.Store == nil || o.Client.Issuer() == "" || config.MaxBodyBytes < 0 {
			return nil, errors.New("back-channel logout requires an issuer, a logout store and a nonnegative body limit")
		}
		if config.MaxBodyBytes == 0 {
			config.MaxBodyBytes = 64 << 10
		}
		if config.VerifyLogoutToken == nil {
			config.VerifyLogoutToken = o.Client.VerifyLogoutToken
		}
		o.BackchannelLogout = &config
	}
	if o.SessionCookieMaxAge == 0 {
		o.SessionCookieMaxAge = DefaultSessionMaxAge
	}
	if o.SessionCookieMaxAge < time.Second || o.SessionCookieMaxAge/time.Second > 1<<31-1 {
		return nil, errors.New("invalid session cookie lifetime")
	}
	if age, ok := SessionStoreMaxAge(o.Sessions); ok && (age <= 0 || age > o.SessionCookieMaxAge.Truncate(time.Second)) {
		return nil, errors.New("session cookie lifetime must cover the store lifetime")
	}
	if o.DefaultReturnTo == "" {
		o.DefaultReturnTo = "/"
	}
	if o.MaxReturnToLength != nil {
		if *o.MaxReturnToLength < -1 {
			return nil, errors.New("invalid continuation length")
		}
		o.MaxReturnToLength = new(*o.MaxReturnToLength)
	}
	if limitedReturnPath(o.DefaultReturnTo, "", o.MaxReturnToLength) == "" {
		return nil, errors.New("BFF return path must stay on its origin")
	}
	if o.AuthRequests == nil && o.EncryptedCookies == nil && o.ResolveAuthRequests == nil {
		o.AuthRequests, err = oauth2.NewMemoryAuthRequestStorage(o.Clock, oauth2.DefaultMaxAuthRequests)
		if err != nil {
			return nil, err
		}
	}
	h := &Handler{opts: o, refreshSkew: 30 * time.Second}
	if o.RefreshSkew != nil {
		if *o.RefreshSkew < 0 {
			return nil, errors.New("negative BFF refresh skew")
		}
		h.refreshSkew = *o.RefreshSkew
	}
	if o.ProxyBase != "" {
		h.proxyHeaders, err = h.opts.Proxy.resolve(o.CSRF.Header, o.Paths)
		if err != nil {
			return nil, err
		}
		up, err := url.Parse(o.ProxyBase)
		if err != nil || !allowedTransport(up, o.AllowLoopbackHTTP) || up.Hostname() == "" || up.User != nil || up.Fragment != "" {
			return nil, errors.New("BFF proxy requires a fixed HTTPS base")
		}
		h.proxyBase = up
		h.upstreamOrigin = up.Scheme + "://" + up.Host
	}
	return h, nil
}
func (h *Handler) cookieName(name string) string {
	if name == sessionCookie {
		return h.opts.Cookie.Name
	}
	return h.opts.Cookie.defaultName(name, !h.opts.InsecureLoopbackCookies)
}
func (h *Handler) readBrowserCookie(r *http.Request, name string) string {
	header := strings.Join(r.Header.Values("Cookie"), "; ")
	if value, ok := CookieValue(header, h.cookieName(name)); ok {
		return value
	}
	if name == sessionCookie && h.opts.Cookie.Name == sessionCookie {
		value, _ := CookieValue(header, "__Host-udibo-session")
		return value
	}
	return ""
}
func (h *Handler) putCookie(w http.ResponseWriter, name, value string, maxAge int) {
	sameSite := h.opts.SessionCookieSameSite
	if name == pendingCookie {
		sameSite = http.SameSiteLaxMode
	}
	if name == sessionCookie && h.opts.Cookie.Ephemeral && maxAge > 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{Name: h.cookieName(name), Value: value, Path: h.opts.Cookie.Path, Domain: h.opts.Cookie.Domain, Secure: !h.opts.InsecureLoopbackCookies, HttpOnly: true, SameSite: sameSite, MaxAge: maxAge})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (h *Handler) sessionStore(write func(string)) SessionStore {
	if config := h.opts.EncryptedCookies; config != nil {
		return &cookieSessions{EncryptedCookieOptions: *config, maxAge: h.opts.SessionCookieMaxAge, name: h.cookieName(sessionCookie), write: write}
	}
	return h.opts.Sessions
}

// ServeHTTP serves the login, callback, logout, session and back-channel routes
// and the resource proxy, and answers 404 for any other path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if config := h.opts.EncryptedCookies; config != nil {
		local := *h
		h = &local
		h.opts.Sessions = h.sessionStore(func(value string) {
			h.putCookie(w, sessionCookie, value, int(h.opts.SessionCookieMaxAge/time.Second))
		})
		if r.URL.Path == h.opts.Paths.Login || r.URL.Path == h.opts.Paths.Callback {
			order, rows, err := config.Keys.openPendingOrdered(h.readBrowserCookie(r, pendingCookie))
			if err != nil {
				order, rows = nil, make(map[string]Pending)
			}
			h.cookieRequests = &cookieRequests{EncryptedCookieOptions: *config, rows: rows, order: order}
			h.opts.AuthRequests = h.cookieRequests
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if requesthost.EndsInDot(r.Host) {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	backchannel := r.Method == http.MethodPost && r.URL.Path == h.opts.Paths.Backchannel && h.opts.BackchannelLogout != nil
	if !backchannel && r.Method != "GET" && r.Method != "HEAD" {
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] != h.opts.Origin {
			writeJSON(w, 403, map[string]string{"error": "forbidden_origin"})
			return
		}
	}
	unsafe := r.Method != "GET" && r.Method != "HEAD"
	proxy := h.opts.ProxyBase != "" && h.opts.Proxy.matches(r.URL.EscapedPath())
	protected := r.URL.Path == h.opts.Paths.Session || proxy || unsafe && r.URL.Path == h.opts.Paths.Logout
	if protected && h.readBrowserCookie(r, sessionCookie) != "" && !h.csrfOK(r) {
		h.rejectCSRFHeader(w)
		return
	}
	if h.opts.ResolveAuthRequests != nil && (r.URL.Path == h.opts.Paths.Login || r.URL.Path == h.opts.Paths.Callback) {
		store, err := h.opts.ResolveAuthRequests(r.Context(), r)
		if err != nil || store == nil {
			if r.URL.Path == h.opts.Paths.Callback && h.opts.OnCallbackError != nil {
				h.opts.OnCallbackError(w, r, CallbackError{Code: "temporarily_unavailable", Description: "sign-in storage unavailable", Cause: err})
			} else {
				writeJSON(w, 503, map[string]string{"error": "temporarily_unavailable"})
			}
			return
		}
		local := *h
		local.opts.AuthRequests = store
		h = &local
	}
	var err error
	switch {
	case backchannel:
		err = h.backchannel(w, r)
	case r.URL.Path == h.opts.Paths.Login && (r.Method == "GET" || r.Method == "POST"):
		err = h.login(w, r)
	case r.URL.Path == h.opts.Paths.Callback && r.Method == "GET":
		err = h.callback(w, r)
		if err != nil && r.Context().Err() == nil && h.opts.OnCallbackError != nil {
			h.opts.OnCallbackError(w, r, callbackFailure(err))
			return
		}
		if refused, ok := err.(*callbackRefusal); ok {
			writeJSON(w, 400, map[string]string{"error": refused.code})
			return
		}
	case r.URL.Path == h.opts.Paths.Session && r.Method == "GET":
		err = h.session(w, r)
	case r.URL.Path == h.opts.Paths.Logout && r.Method == "POST":
		err = h.logout(w, r)
	case r.URL.Path == h.opts.Paths.Logout && r.Method == "GET":
		if !logoutProvenance(r, h.opts.Origin) {
			writeJSON(w, 403, map[string]string{"error": "csrf_validation_failed"})
			return
		}
		err = h.logout(w, r)
	case proxy:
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
		if r.Context().Err() != nil {
			return
		}
		status := http.StatusBadGateway
		var large *SessionCookieTooLargeError
		if errors.As(err, &large) {
			status = http.StatusInternalServerError
		} else if errors.Is(err, ErrSession) {
			status = 401
		} else if errors.Is(err, errRequest) {
			status = 400
		}
		code := http.StatusText(status)
		if errors.Is(err, errRequest) {
			code = "invalid_request"
		}
		writeJSON(w, status, map[string]string{"error": code})
	}
}

func logoutProvenance(r *http.Request, origin string) bool {
	if v := r.Header.Values("Sec-Fetch-Site"); len(v) > 0 {
		return len(v) == 1 && (v[0] == "same-origin" || v[0] == "none")
	}
	if v := r.Header.Values("Origin"); len(v) > 0 {
		return len(v) == 1 && v[0] == origin
	}
	if v := r.Header.Values("Referer"); len(v) == 1 {
		u, err := url.Parse(v[0])
		return err == nil && u.User == nil && u.Scheme+"://"+u.Host == origin
	}
	return false
}

var errRequest = errors.New("invalid browser request")

func browserBinding(pending, session string) string {
	// The fixed-length session digest also binds anonymous (empty) sessions.
	sessionHash := sha256.Sum256([]byte(session))
	return pending + "." + hex.EncodeToString(sessionHash[:])
}

// For Strict cookies, retain only a digest of the authenticated old cookie
// inside the pending cookie. Two complete sealed sessions may exceed 4 KiB.
func (h *Handler) previousCookieKey(cookie string) string {
	if _, err := h.opts.EncryptedCookies.Keys.OpenSession(cookie, h.opts.SessionCookieMaxAge); err != nil {
		return ""
	}
	key, err := sessionCookieKey(cookie)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(key[:])
}

// Browser cookies use whole seconds. The stored record enforces the exact deadline.
func (h *Handler) pendingCookieAge() int {
	ttl := h.opts.Client.AuthRequestLifetime()
	return int(1 + (ttl-1)/time.Second)
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) error {
	state := parseLoginState(h.readBrowserCookie(r, pendingCookie))
	if h.cookieRequests != nil {
		state = loginState{binding: sealedBrowserBinding}
	} else if state.binding == "" {
		state = loginState{binding: cookieID()}
	}
	old := h.readBrowserCookie(r, sessionCookie)
	store := &loginRequests{AuthRequestStorage: h.opts.AuthRequests, returnTo: limitedReturnPath(r.URL.Query().Get("return_to"), h.opts.DefaultReturnTo, h.opts.MaxReturnToLength)}
	if h.opts.SessionCookieSameSite == http.SameSiteStrictMode {
		if textlen.UTF16(old) <= maxRecordedSessionIDLength {
			if h.cookieRequests != nil {
				old = h.previousCookieKey(old)
			}
			replaced, err := oauth2.NewSecret(old)
			if err != nil {
				return errRequest
			}
			store.replacesSession = replaced
		}
		old = ""
	}
	binding := browserBinding(state.binding, old)
	options := oauth2.StoredAuthorizationOptions{Scope: h.opts.Scope}
	if h.opts.LoginOptions != nil {
		supplied, err := h.opts.LoginOptions(r.Context(), r)
		if err != nil {
			return err
		}
		if supplied.Scope.Present() {
			options.Scope = supplied.Scope
		}
		options.Extra, options.MaxAge, options.ScopeForwarded = supplied.Extra, supplied.MaxAge, supplied.ScopeForwarded
	}
	target, err := h.opts.Client.AuthorizeStoredWithOptions(r.Context(), store, binding, h.opts.Origin+h.opts.Paths.Callback, options)
	if err != nil {
		if r.Context().Err() != nil {
			return err
		}
		failure, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "server_error", Cause: err})
		return failure.Write(w, oauth2.ProblemDetailsFormat)
	}
	var pending string
	if h.cookieRequests != nil {
		pending, err = h.cookieRequests.sealed(h.cookieName(pendingCookie))
		if err != nil {
			return err
		}
	} else {
		authorize, err := url.Parse(target)
		if err != nil {
			return err
		}
		state.add(authorize.Query().Get("state"))
		pending = state.encodeCookie()
	}
	h.putCookie(w, pendingCookie, pending, h.pendingCookieAge())
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// A Strict session cookie stays off a cross-site callback, so a later pending
// sign-in can only end this session if the Lax pending cookie names it.
func (h *Handler) recordsSessionForPendingSignIns(cookie string) bool {
	return h.opts.SharedSessions == nil && h.opts.SessionCookieSameSite == http.SameSiteStrictMode &&
		!h.opts.Cookie.Ephemeral && textlen.UTF16(cookie) <= maxRecordedSessionIDLength
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) error {
	pending := h.readBrowserCookie(r, pendingCookie)
	if pending == "" {
		return errRequest
	}
	state := parseLoginState(pending)
	if h.cookieRequests != nil {
		state = loginState{binding: sealedBrowserBinding}
	}
	old := h.readBrowserCookie(r, sessionCookie)
	redirect := h.opts.Origin + h.opts.Paths.Callback
	presented := old
	boundSession := old
	if h.opts.SessionCookieSameSite == http.SameSiteStrictMode {
		boundSession = ""
		if h.cookieRequests != nil {
			presented = h.previousCookieKey(old)
		}
	}
	presentedSession, err := oauth2.NewSecret(presented)
	if err != nil {
		return errRequest
	}
	store := &loginRequests{AuthRequestStorage: h.opts.AuthRequests, presentedSession: presentedSession}
	token, err := h.opts.Client.CallbackStored(r.Context(), store, browserBinding(state.binding, boundSession), redirect, redirect+"?"+r.URL.RawQuery)
	if err != nil {
		if errors.Is(err, oauth2.ErrAuthenticationAge) {
			return &callbackRefusal{code: "login_required", cause: err}
		}
		if errors.Is(err, oauth2.ErrInvalidCallback) || errors.Is(err, oauth2.ErrInvalidIDToken) {
			return errRequest
		}
		if e, ok := err.(*oauth2.Error); ok && e.IsUpstream() {
			switch e.Code() {
			case "access_denied", "invalid_grant", "login_required", "consent_required", "interaction_required", "account_selection_required", "unauthorized_client", "unsupported_response_type", "invalid_scope", "invalid_target", "server_error", "temporarily_unavailable":
				return &callbackRefusal{code: e.Code()}
			}
		}
		return errRequest
	}
	var user map[string]json.RawMessage
	var binding *LogoutBinding
	if !token.IDToken.IsEmpty() && (h.opts.ResolveUser == nil || h.opts.BackchannelLogout != nil) {
		user, err = h.opts.Client.VerifyIDToken(r.Context(), token, "")
		if errors.Is(err, oauth2.ErrInvalidIDToken) {
			return errRequest
		}
		if err != nil {
			return err
		}
		if h.opts.BackchannelLogout != nil {
			var subject oauth2.LogoutSubject
			if err := json.Unmarshal(user["sub"], &subject.Subject); err != nil || subject.Subject == "" {
				return errRequest
			}
			if raw := user["sid"]; raw != nil {
				if err := json.Unmarshal(raw, &subject.SID); err != nil || subject.SID == nil || subject.SID.IsEmpty() {
					return errRequest
				}
			}
			binding = new(h.logoutBinding(subject))
		}
	}
	if h.opts.ResolveUser != nil {
		user, err = h.opts.ResolveUser(r.Context(), token)
		if err != nil {
			return err
		}
	}
	now := h.opts.Clock().Truncate(time.Millisecond)
	s := Session{Tokens: bundle(token), RefreshToken: token.RefreshToken, User: user, Logout: binding, CreatedAt: now, UpdatedAt: now}
	s.Issuer, s.Subject = idTokenPrincipal(token.IDToken)
	attach := h.opts.SharedSessions != nil && (old != "" || !store.replacesSession.IsEmpty())
	if attach && old == "" {
		old = store.replacesSession.Expose()
	}
	var cookie string
	if attach {
		if sessionSubject(s) == "" {
			return errRequest
		}
		cookie, err = h.opts.SharedSessions.Attach(r.Context(), old, s)
	} else {
		cookie, err = h.opts.Sessions.Create(r.Context(), s)
	}
	if err != nil {
		return err
	}
	if err := validateSessionCookie(h.cookieName(sessionCookie), cookie); err != nil {
		_ = h.opts.Sessions.Destroy(context.WithoutCancel(r.Context()), cookie)
		return err
	}
	if !store.replacesSession.IsEmpty() && (old == "" || h.cookieRequests != nil) {
		if h.cookieRequests == nil {
			old = store.replacesSession.Expose()
		} else {
			digest, err := hex.DecodeString(store.replacesSession.Expose())
			if err != nil || len(digest) != sha256.Size {
				return errRequest
			}
			err = h.opts.EncryptedCookies.Uses.Use(r.Context(), [32]byte(digest), h.opts.Clock().Add(h.opts.SessionCookieMaxAge), func() bool { return true })
			if err != nil && !errors.Is(err, ErrSession) {
				return err
			}
		}
	}
	if !attach && old != "" && old != cookie {
		if err = h.opts.Sessions.Destroy(r.Context(), old); err != nil {
			_ = h.opts.Sessions.Destroy(context.WithoutCancel(r.Context()), cookie)
			return err
		}
	}
	if !attach && !state.session.IsEmpty() && !state.session.EqualString(old) && !state.session.EqualString(cookie) {
		if err = h.opts.Sessions.Destroy(r.Context(), state.session.Expose()); err != nil {
			_ = h.opts.Sessions.Destroy(context.WithoutCancel(r.Context()), cookie)
			return err
		}
	}
	state.remove(r.URL.Query().Get("state"))
	switch {
	case h.cookieRequests != nil && len(h.cookieRequests.rows) > 0:
		remaining, err := h.cookieRequests.sealed(h.cookieName(pendingCookie))
		if err != nil {
			return err
		}
		h.putCookie(w, pendingCookie, remaining, h.pendingCookieAge())
	case h.cookieRequests == nil && len(state.pending) > 0:
		state.session = oauth2.Secret{}
		if h.recordsSessionForPendingSignIns(cookie) {
			state.session, err = oauth2.NewSecret(cookie)
			if err != nil {
				return errRequest
			}
		}
		h.putCookie(w, pendingCookie, state.encodeCookie(), h.pendingCookieAge())
	default:
		h.putCookie(w, pendingCookie, "", -1)
	}
	if !attach || cookie != old {
		h.putCookie(w, sessionCookie, cookie, int(h.opts.SessionCookieMaxAge/time.Second))
	}
	http.Redirect(w, r, h.opts.Origin+limitedReturnPath(store.returnTo, h.opts.DefaultReturnTo, h.opts.MaxReturnToLength), http.StatusFound)
	return nil
}
func bundle(t *oauth2.ClientToken) TokenBundle {
	b := TokenBundle{AccessToken: t.AccessToken, TokenType: t.TokenType, Scope: t.Scope, IDToken: t.IDToken}
	if t.ExpiresAt != nil {
		b.AccessTokenExpiresAt = new(t.ExpiresAt.Truncate(time.Millisecond))
	}
	return b
}
func (s Session) token() *oauth2.ClientToken {
	v := &oauth2.ClientToken{AccessToken: s.Tokens.AccessToken, TokenType: s.Tokens.TokenType, Scope: s.Tokens.Scope, IDToken: s.Tokens.IDToken, RefreshToken: s.RefreshToken}
	if s.Tokens.AccessTokenExpiresAt != nil {
		v.ExpiresAt = new(s.Tokens.AccessTokenExpiresAt.Truncate(time.Millisecond))
	}
	return v
}
func (h *Handler) session(w http.ResponseWriter, r *http.Request) error {
	s, err := h.opts.Sessions.Read(r.Context(), h.readBrowserCookie(r, sessionCookie))
	if err != nil {
		return err
	}
	out := map[string]any{"isAuthenticated": s != nil, "user": nil, "sessionExpiresIn": nil, "logoutUrl": nil}
	if s != nil {
		out["user"] = s.User
		out["logoutUrl"] = h.opts.Paths.Logout
		if exp := s.Tokens.AccessTokenExpiresAt; exp != nil {
			out["sessionExpiresIn"] = max(0, math.Round((float64(exp.UnixMilli())-float64(h.opts.Clock().UnixMilli()))/1000))
		}
	}
	writeJSON(w, 200, out)
	return nil
}
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) error {
	cookie := h.readBrowserCookie(r, sessionCookie)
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
	h.putCookie(w, sessionCookie, "", -1)
	if _, present := CookieValue(strings.Join(r.Header.Values("Cookie"), "; "), "__Host-udibo-session"); present && !h.opts.InsecureLoopbackCookies {
		h.putCookie(w, "__Host-udibo-session", "", -1)
	}
	h.putCookie(w, pendingCookie, "", -1)
	if s != nil {
		if !s.RefreshToken.IsEmpty() {
			err = h.opts.Client.Revoke(r.Context(), s.RefreshToken.Expose(), "refresh_token")
		} else {
			err = h.opts.Client.Revoke(r.Context(), s.Tokens.AccessToken.Expose(), "access_token")
		}
		if err != nil {
			return err
		}
	}
	status := http.StatusSeeOther
	if r.Method == http.MethodGet {
		status = http.StatusFound
	}
	target := h.opts.Origin + limitedReturnPath(r.URL.Query().Get("return_to"), h.opts.DefaultReturnTo, h.opts.MaxReturnToLength)
	if h.opts.RPInitiatedLogout {
		var hint string
		if s != nil {
			hint = s.Tokens.IDToken.Expose()
		}
		// A cold backend may need discovery even after the local session is gone.
		if provider, err := h.opts.Client.EndSessionURL(r.Context(), target, hint); err == nil {
			target = provider
		} else if s != nil {
			return err
		}
	}
	http.Redirect(w, r, target, status)
	return nil
}

// idTokenPrincipal reads iss and sub from an ID token the client already
// verified at the token endpoint.
func idTokenPrincipal(idToken oauth2.Secret) (issuer, subject string) {
	parts := strings.Split(idToken.Expose(), ".")
	if len(parts) != 3 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", ""
	}
	return claims.Issuer, claims.Subject
}

// sameIDTokenPrincipal reports whether a refreshed ID token keeps the iss and
// sub a session recorded at sign-in (OpenID Connect Core 1.0 §12.2), for a
// session that no longer holds its ID token.
func sameIDTokenPrincipal(s *Session, refreshed oauth2.Secret) bool {
	want := s.Subject
	if want == "" {
		_ = json.Unmarshal(s.User["sub"], &want)
	}
	if refreshed.IsEmpty() || !s.Tokens.IDToken.IsEmpty() || want == "" {
		return true
	}
	issuer, subject := idTokenPrincipal(refreshed)
	return subject == want && (s.Issuer == "" || issuer == s.Issuer)
}

func refreshFailure(ctx context.Context, lease SessionLease, err error) error {
	if e, ok := err.(*oauth2.Error); ok && e.Code() == "invalid_grant" {
		if err := lease.Destroy(ctx); err != nil {
			return err
		}
		return ErrSession
	}
	return err
}

func (h *Handler) proxy(w http.ResponseWriter, r *http.Request) error {
	prefix := h.opts.Proxy.MountPath
	if h.opts.Proxy.KeepPrefix {
		prefix = ""
	}
	url, err := ResolveProxyURL(h.opts.ProxyBase, h.opts.Origin+r.URL.RequestURI(), prefix)
	if err != nil {
		return errRequest
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, url.String(), r.Body)
	if err != nil {
		return errRequest
	}
	copyProxyRequestHeaders(out.Header, r.Header, h.proxyHeaders)
	var res *http.Response
	err = h.withSessionToken(r.Context(), h.opts.Sessions, h.readBrowserCookie(r, sessionCookie), func(session *Session, token *oauth2.ClientToken, refreshed bool) (*oauth2.ClientToken, error) {
		if refreshed || h.opts.Proxy.DisableRetryOn401 {
			res, err = h.opts.Client.DoResource(r.Context(), out, h.upstreamOrigin, token)
			return nil, err
		}
		var updated *oauth2.ClientToken
		res, updated, err = h.opts.Client.DoResourceWithRefreshFunc(r.Context(), out, h.upstreamOrigin, token, func(ctx context.Context, refreshToken string) (*oauth2.ClientToken, error) {
			return h.refreshSessionToken(ctx, session, refreshToken)
		})
		return updated, err
	})
	if res != nil {
		defer res.Body.Close()
	}
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("missing upstream response")
	}
	copyProxyHeaders(w.Header(), res.Header, url, h.proxyBase, prefix)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
	return nil
}

func (h *Handler) rejectCSRFHeader(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":             "csrf_validation_failed",
		"error_description": "Send the " + h.opts.CSRF.Header + " header. See https://www.udibo.com/docs/oauth2/go/guides/add-sign-in",
	})
}
