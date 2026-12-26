// Package devidp runs the local development identity provider.
package devidp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

type config struct {
	Hostname    string          `json:"hostname"`
	Port        int             `json:"port"`
	Issuer      string          `json:"issuer"`
	Consent     string          `json:"consent"`
	RequirePKCE bool            `json:"requirePKCE"`
	Scopes      []string        `json:"scopesSupported"`
	Lifetime    int64           `json:"accessTokenLifetime"`
	Grants      map[string]bool `json:"grants"`
	SigningKey  json.RawMessage `json:"signingKey"`
	Algorithms  []string        `json:"signingAlgorithms"`
	Users       []user          `json:"users"`
	Clients     []client        `json:"clients"`
	Origins     []string        `json:"corsOrigins"`
}
type user struct {
	ID       string         `json:"id"`
	Username string         `json:"username"`
	Password string         `json:"password"`
	Claims   map[string]any `json:"claims"`
}

func (u *user) UserID() string { return u.ID }

type client struct {
	ID        string             `json:"id"`
	Secret    *string            `json:"secret"`
	Redirects []string           `json:"redirectUris"`
	Logout    []string           `json:"postLogoutRedirectUris"`
	Grants    []oauth2.GrantType `json:"grants"`
	Owner     string             `json:"ownerUserId"`
	Format    string             `json:"accessTokenFormat"`
	IDAlg     string             `json:"idTokenSignedResponseAlg"`
	AccessAlg string             `json:"accessTokenSignedResponseAlg"`
	Audience  string             `json:"audience"`
}

func (c *client) ClientID() string { return c.ID }
func defaults() config {
	redirects := []string{"http://localhost:3000/callback", "http://localhost:5173/callback", "http://localhost:8000/callback"}
	return config{Hostname: "127.0.0.1", Port: 9000, Consent: "auto", RequirePKCE: true, Scopes: []string{"openid", "profile", "email", "offline_access"}, Lifetime: 3600, Grants: map[string]bool{"authorization_code": true, "refresh_token": true, "client_credentials": true, "password": false}, Users: []user{{ID: "user-alice", Username: "alice@example.com", Password: "password", Claims: map[string]any{"name": "Alice Example", "email": "alice@example.com", "email_verified": true}}}, Clients: []client{{ID: "dev-client", Secret: new("dev-secret"), Owner: "user-alice", Redirects: redirects, Grants: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType}}, {ID: "dev-public-client", Redirects: redirects, Grants: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType}}}}
}

// Check exact names before encoding/json decodes into a struct. Its default
// case-insensitive matching could otherwise retain seed values on replacement.
func exactFields(raw []byte, model any) (map[string]json.RawMessage, error) {
	fields, err := jsonobject.Decode(raw)
	if err != nil {
		return nil, err
	}
	t := reflect.TypeOf(model)
	allowed := make(map[string]bool, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		allowed[t.Field(i).Tag.Get("json")] = true
	}
	for name, v := range fields {
		if !allowed[name] || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, errors.New("unknown or null provider config member")
		}
	}
	return fields, nil
}
func loadConfig(raw []byte) (config, error) {
	c := defaults()
	fields, err := exactFields(raw, c)
	if err != nil {
		return config{}, errors.New("invalid development provider config")
	}
	// Decode replacement arrays into fresh slices so fields omitted from a configured
	// client or user cannot inherit a credential from the built-in demo.
	if fields["clients"] != nil {
		c.Clients = nil
	}
	if fields["users"] != nil {
		c.Users = nil
	}
	for name, model := range map[string]any{"clients": client{}, "users": user{}} {
		if value := fields[name]; value != nil {
			var rows []json.RawMessage
			if err := json.Unmarshal(value, &rows); err != nil {
				return config{}, errors.New("expected config array")
			}
			for _, row := range rows {
				if _, err := exactFields(row, model); err != nil {
					return config{}, err
				}
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	if err = d.Decode(&c); err != nil {
		return config{}, errors.New("invalid development provider config field")
	}
	return c, nil
}
func loopback(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}
func webURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, "\\\r\n") || (u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname()))) {
		return nil, errors.New("expected HTTPS or a loopback HTTP URL")
	}
	return u, nil
}
func (c *config) validate() error {
	if c.Hostname == "" || c.Port < 0 || c.Port > 65535 || c.Lifetime <= 0 || c.Lifetime > int64((time.Duration(1<<63-1))/time.Second) || (c.Consent != "prompt" && c.Consent != "auto") {
		return errors.New("invalid development provider settings")
	}
	if _, err := oauth2.NewScope(c.Scopes...); err != nil {
		return err
	}
	for g := range c.Grants {
		if _, ok := defaults().Grants[g]; !ok {
			return errors.New("unsupported provider grant")
		}
	}
	for _, raw := range c.Origins {
		u, err := webURL(raw)
		if err != nil || raw != u.Scheme+"://"+u.Host {
			return errors.New("invalid CORS origin")
		}
	}
	for i := range c.Users {
		u := &c.Users[i]
		if u.ID == "" || u.Username == "" || u.Password == "" {
			return errors.New("user id, username and password required")
		}
	}
	for i := range c.Clients {
		v := &c.Clients[i]
		if v.Secret != nil && *v.Secret == "" {
			return errors.New("empty confidential client secret")
		}
		if v.Format == "" {
			v.Format = "opaque"
		}
		if v.Format != "opaque" && v.Format != "jwt" || v.Format != "jwt" && (v.Audience != "" || v.AccessAlg != "") {
			return errors.New("invalid access token profile")
		}
		if v.Grants == nil {
			v.Grants = []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType}
		}
		if slices.Contains(v.Grants, oauth2.AuthorizationCodeGrantType) && len(v.Redirects) == 0 {
			return errors.New("authorization-code client requires a redirect URI")
		}
		for _, g := range v.Grants {
			if _, ok := c.Grants[string(g)]; !ok {
				return errors.New("unsupported client grant")
			}
		}
		for _, raw := range slices.Concat(v.Redirects, v.Logout) {
			if _, err := webURL(raw); err != nil {
				return err
			}
		}
	}
	return nil
}
func (c config) keys(env string) (*oauth2.SigningKeys, []string, error) {
	raw := c.SigningKey
	if env != "" {
		raw = []byte(env)
	} else if len(raw) > 0 && c.Algorithms != nil {
		return nil, nil, errors.New("choose signingKey or signingAlgorithms")
	}
	var keys []jose.JSONWebKey
	if len(raw) > 0 {
		items := []json.RawMessage{raw}
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, nil, errors.New("invalid signing key list")
			}
		}
		for _, item := range items {
			k, err := oauth2.ImportSigningKey(item)
			if err != nil {
				return nil, nil, errors.New("invalid private signing key")
			}
			keys = append(keys, k)
		}
	} else {
		algs := c.Algorithms
		if algs == nil {
			algs = []string{"ES256", "RS256"}
		}
		for _, alg := range algs {
			k, err := oauth2.GenerateSigningKey(alg)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, k)
		}
	}
	for _, v := range c.Clients {
		for _, alg := range []string{v.AccessAlg, v.IDAlg} {
			if alg != "" && !slices.ContainsFunc(keys, func(k jose.JSONWebKey) bool { return alg == k.Algorithm }) {
				return nil, nil, fmt.Errorf("missing signing algorithm for client %q", v.ID)
			}
		}
	}
	algorithms := make([]string, len(keys))
	for i, key := range keys {
		algorithms[i] = key.Algorithm
	}
	signingKeys, err := oauth2.NewSigningKeys(keys...)
	return signingKeys, algorithms, err
}
