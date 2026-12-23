// Package bffharness runs the shared BFF control protocol on loopback.
package bffharness

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

type Handler struct {
	origin string
	clock  atomic.Int64
	app    atomic.Pointer[bff.Handler]
}

// New constructs an isolated harness at its configured public origin.
func New(origin string) *Handler {
	h := &Handler{origin: origin}
	h.clock.Store(1767225600)
	return h
}

func decodeBFFControl(r *http.Request, dest any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 65537))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid control body")
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/__conformance/") {
		if app := h.app.Load(); app != nil {
			app.ServeHTTP(w, r)
		} else {
			w.WriteHeader(503)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_seeded"})
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == "GET" && r.URL.Path == "/__conformance/info" {
		_ = json.NewEncoder(w).Encode(map[string]string{"language": "go", "role": "bff"})
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var err error
	switch r.URL.Path {
	case "/__conformance/bff/reset":
		h.app.Store(nil)
		h.clock.Store(1767225600)
	case "/__conformance/bff/configure":
		err = h.configure(r)
	case "/__conformance/clock":
		var op struct{ Set, Advance *int64 }
		if err = decodeBFFControl(r, &op); err == nil {
			switch {
			case op.Set != nil && op.Advance == nil:
				h.clock.Store(*op.Set)
			case op.Advance != nil && op.Set == nil:
				h.clock.Add(*op.Advance)
			default:
				err = errors.New("invalid clock control")
			}
		}
		if err == nil {
			_ = json.NewEncoder(w).Encode(map[string]int64{"now": h.clock.Load()})
			return
		}
	default:
		w.WriteHeader(404)
		return
	}
	if err != nil {
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": err.Error()})
		return
	}
	w.WriteHeader(204)
}

// Only the two configured literal loopback origins may receive harness traffic.
type bffTransport map[string]bool

func (t bffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t[r.URL.Scheme+"://"+r.URL.Host] {
		return nil, errors.New("unconfigured BFF harness origin")
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (h *Handler) configure(r *http.Request) error {
	var c struct {
		Issuer, Origin    string
		Scope             oauth2.Scope
		RPInitiatedLogout bool          `json:"rp_initiated_logout"`
		DefaultReturnTo   string        `json:"default_return_to"`
		ClientID          string        `json:"client_id"`
		ClientSecret      oauth2.Secret `json:"client_secret"`
		Upstream          string        `json:"api_upstream"`
		Prefix            string        `json:"api_prefix"`
		RefreshSkew       *int64        `json:"refresh_skew_seconds"`
		SessionStore      string        `json:"session_store"`
		BackchannelLogout *struct {
			MaxBodyBytes *int64 `json:"max_body_bytes"`
			Replay       bool
		} `json:"backchannel_logout"`
		ResolveUser *struct {
			Sub string
		} `json:"resolve_user"`
		Cookie struct {
			SameSite string `json:"same_site"`
			Secure   *bool
		}
	}
	if err := decodeBFFControl(r, &c); err != nil {
		return err
	}
	if c.Origin == "" {
		c.Origin = h.origin
	}
	if c.SessionStore != "" && c.SessionStore != "memory" && c.SessionStore != "cookie" || c.Prefix != "" && c.Prefix != "/api" {
		return errors.New("unsupported BFF configuration")
	}
	allowed := bffTransport{}
	for _, raw := range []string{c.Issuer, c.Upstream} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() || u.User != nil || u.Scheme != "http" {
			return errors.New("literal loopback fake required")
		}
		allowed[u.Scheme+"://"+u.Host] = true
	}
	now := func() time.Time { return time.Unix(h.clock.Load(), 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret, Clock: now, AllowLoopbackHTTP: true, HTTPClient: &http.Client{Transport: allowed}})
	if err != nil {
		return err
	}
	sessions, err := bff.NewMemorySessionStore(now, bff.DefaultSessionMaxAge)
	if err != nil {
		return err
	}
	o := bff.Options{Client: client, Clock: now, Sessions: sessions, DefaultReturnTo: c.DefaultReturnTo, RPInitiatedLogout: c.RPInitiatedLogout, Origin: c.Origin, Scope: c.Scope, ProxyBase: c.Upstream, AllowLoopbackHTTP: true}
	if c.SessionStore == "cookie" {
		keys, err := bff.NewCookieKeys([][]byte{[]byte("Go conformance BFF cookie fixture secret")}, "", now)
		if err != nil {
			return err
		}
		o.Sessions = nil
		o.EncryptedCookies = &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(now)}
	}
	o.InsecureLoopbackCookies = c.Cookie.Secure != nil && !*c.Cookie.Secure
	switch c.Cookie.SameSite {
	case "", "Lax":
	case "None":
		o.SessionCookieSameSite = http.SameSiteNoneMode
	case "Strict":
		o.SessionCookieSameSite = http.SameSiteStrictMode
	default:
		return errors.New("invalid SameSite value")
	}
	if config := c.BackchannelLogout; config != nil {
		o.BackchannelLogout = &bff.BackchannelLogoutOptions{Store: sessions}
		if config.Replay {
			o.BackchannelLogout.Replay = oauth2.NewMemoryDPoPReplayStore(now)
		}
		if limit := config.MaxBodyBytes; limit != nil {
			if *limit <= 0 {
				return errors.New("invalid logout body limit")
			}
			o.BackchannelLogout.MaxBodyBytes = *limit
		}
	}
	if resolve := c.ResolveUser; resolve != nil {
		if resolve.Sub == "" {
			return errors.New("invalid resolve_user")
		}
		sub, err := json.Marshal(resolve.Sub)
		if err != nil {
			return err
		}
		o.ResolveUser = func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error) {
			return map[string]json.RawMessage{"sub": sub}, nil
		}
	}
	if c.RefreshSkew != nil {
		if *c.RefreshSkew < 0 || *c.RefreshSkew > math.MaxInt64/int64(time.Second) {
			return errors.New("invalid refresh skew")
		}
		o.RefreshSkew = new(time.Duration(*c.RefreshSkew) * time.Second)
	}
	app, err := bff.New(o)
	if err == nil {
		h.app.Store(app)
	}
	return err
}
