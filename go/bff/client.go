package bff

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
	"github.com/udibo/oauth2/go/internal/publicsuffix"
)

// ClientOptions configures one user's cookie-authenticated BFF client. Use a
// separate cookie jar for each user when supplying an HTTP client.
type ClientOptions struct {
	Origin            string
	Paths             Paths
	AuthorizeEndpoint string
	CSRF              CSRFOptions
	HTTPClient        *http.Client
	AllowLoopbackHTTP bool
	OnEvent           func(context.Context, oauth2.ClientEvent)
}

// Client is a server-side caller of a BFF's session, login and logout routes
// for one user, such as a server-rendered page or a test. Create one with
// NewClient.
type Client struct {
	events oauth2.ClientEvents
	o      ClientOptions
	http   *http.Client
}

// SessionState is the browser-visible BFF session. The zero value is signed out.
type SessionState = oauth2.ClientSessionState

// NewClient requires a trusted origin. It sets a 30 second timeout and a cookie
// jar when the HTTP client has none, and never follows redirects.
func NewClient(o ClientOptions) (*Client, error) {
	u, err := url.Parse(o.Origin)
	if err != nil || !allowedTransport(u, o.AllowLoopbackHTTP) || u.Hostname() == "" || u.User != nil || o.Origin != u.Scheme+"://"+u.Host {
		return nil, errors.New("BFF client requires a trusted origin")
	}
	if err := o.Paths.resolve(); err != nil {
		return nil, err
	}
	if err := o.CSRF.resolve(); err != nil {
		return nil, err
	}
	if o.CSRF.Value == "" {
		o.CSRF.Value = "1"
	}
	var hc http.Client
	if o.HTTPClient != nil {
		hc = *o.HTTPClient
	}
	if hc.Timeout == 0 {
		hc.Timeout = 30 * time.Second
	}
	if hc.Jar == nil {
		hc.Jar, err = cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List{}})
		if err != nil {
			return nil, err
		}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{o: o, http: &hc}, nil
}

func (c *Client) redirect(path, returnTo string) string {
	target := c.o.Origin + path
	if returnTo != "" {
		target += "?" + url.Values{"return_to": {SafeReturnTo(returnTo, ReturnToOptions{})}}.Encode()
	}
	return target
}

// LoginURL returns the BFF login route with a safe return_to parameter.
func (c *Client) LoginURL(returnTo string) string { return c.redirect(c.o.Paths.Login, returnTo) }

// LogoutURL returns the BFF logout route with a safe return_to parameter.
func (c *Client) LogoutURL(returnTo string) string { return c.redirect(c.o.Paths.Logout, returnTo) }

// LoginContinuation returns the login URL that resumes returnTo, keeping an
// in-flight authorization request intact.
func (c *Client) LoginContinuation(returnTo string) string {
	return LoginContinuation(returnTo, LoginContinuationOptions{LoginPath: c.o.Origin + c.o.Paths.Login, AuthorizeEndpoint: c.o.AuthorizeEndpoint})
}

func (c *Client) emit(ctx context.Context, e oauth2.ClientEvent) {
	c.events.Publish(e)
	if c.o.OnEvent != nil {
		defer func() { recover() }()
		c.o.OnEvent(ctx, e)
	}
}

// Do sends a request to the configured origin, including its session cookies
// and CSRF header. Redirects are returned to the caller.
func (c *Client) Do(ctx context.Context, r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" || r.URL.Scheme+"://"+r.URL.Host != c.o.Origin || r.Host != "" && r.Host != r.URL.Host {
		return nil, errors.New("request outside BFF origin")
	}
	r = r.Clone(ctx)
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	r.Header.Set(c.o.CSRF.Header, c.o.CSRF.Value)
	if r.Method != "GET" && r.Method != "HEAD" {
		r.Header.Set("Origin", c.o.Origin)
	}
	res, err := c.http.Do(r)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		c.emit(ctx, oauth2.ClientEvent{Kind: oauth2.ClientLoggedOut, Reason: "session_expired"})
	}
	return res, err
}

// Session reads the current BFF session. A 401 returns the signed-out zero
// value. Transport and malformed-response failures also return an error.
func (c *Client) Session(ctx context.Context) (SessionState, error) {
	s, err := c.RenewSession(ctx)
	if err != nil {
		c.emit(ctx, oauth2.ClientEvent{Kind: oauth2.ClientFailed, Err: err})
	}
	return s, err
}

// RenewSession probes the session without notifying error observers.
func (c *Client) RenewSession(ctx context.Context) (SessionState, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.o.Origin+c.o.Paths.Session, nil)
	if err != nil {
		return SessionState{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set(c.o.CSRF.Header, c.o.CSRF.Value)
	resp, err := c.http.Do(req)
	if err != nil {
		return SessionState{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return SessionState{}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionState{}, errors.New("BFF session endpoint refused the request")
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return SessionState{}, err
	}
	if len(data) > limit {
		return SessionState{}, errors.New("BFF session response exceeded size limit")
	}
	fields, err := jsonobject.Decode(data)
	if err != nil {
		return SessionState{}, err
	}
	switch string(fields["isAuthenticated"]) {
	case "false":
		return SessionState{}, nil
	case "true":
	default:
		return SessionState{}, errors.New("invalid BFF session status")
	}
	s := SessionState{IsAuthenticated: true}
	for k, out := range map[string]any{"user": &s.User, "sessionExpiresIn": &s.SessionExpiresIn, "logoutUrl": &s.LogoutURL} {
		if v := fields[k]; v != nil && json.Unmarshal(v, out) != nil {
			return SessionState{}, errors.New("invalid BFF session state")
		}
	}
	if s.LogoutURL != "" && returnPath(strings.TrimPrefix(s.LogoutURL, c.o.Origin), "") == "" {
		return SessionState{}, errors.New("invalid BFF logout path")
	}
	return s, nil
}

// Logout returns the URL to navigate to and notifies the application of local sign-out.
func (c *Client) Logout(ctx context.Context, returnTo string) string {
	c.emit(ctx, oauth2.ClientEvent{Kind: oauth2.ClientLoggedOut, Reason: "user"})
	return c.LogoutURL(returnTo)
}

// Subscribe registers a listener for this user's client events.
func (c *Client) Subscribe(fn func(oauth2.ClientEvent)) func() { return c.events.Subscribe(fn) }

// BeginLogin returns the BFF login URL for returnTo.
func (c *Client) BeginLogin(ctx context.Context, returnTo string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return c.LoginURL(returnTo), nil
}

// BeginLogout ends the BFF session and returns where to send the browser next.
func (c *Client) BeginLogout(ctx context.Context, returnTo string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return c.Logout(ctx, returnTo), nil
}

// GetSession returns the browser-visible session state.
func (c *Client) GetSession(ctx context.Context) (SessionState, error) { return c.Session(ctx) }

// GetUser returns the signed-in user's claims, or nil when signed out.
func (c *Client) GetUser(ctx context.Context) (map[string]json.RawMessage, error) {
	s, err := c.Session(ctx)
	return s.User, err
}

var _ oauth2.ApplicationClient = (*Client)(nil)
