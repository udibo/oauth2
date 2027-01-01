package identityharness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity/external"
)

// externalConfig is one external provider and client, reached only through
// fake upstreams.
type externalConfig struct {
	Provider          string                  `json:"provider"`
	Issuer            *string                 `json:"issuer"`
	ClientID          string                  `json:"client_id"`
	ClientSecret      *string                 `json:"client_secret"`
	Scopes            []string                `json:"scopes"`
	AuthMethod        oauth2.ClientAuthMethod `json:"token_endpoint_auth_method"`
	MaxTransientAgeMS *int64                  `json:"max_transient_age_ms"`
	Upstream          map[string]string       `json:"upstream"`

	AuthorizationEndpoint *string           `json:"authorization_endpoint"`
	TokenEndpoint         *string           `json:"token_endpoint"`
	UserInfoEndpoint      *string           `json:"userinfo_endpoint"`
	RequireISS            bool              `json:"require_iss"`
	UsesPKCE              bool              `json:"uses_pkce"`
	ScopeSeparator        string            `json:"scope_separator"`
	AuthorizationParams   map[string]string `json:"authorization_params"`
	Audience              *string           `json:"audience"`
	AZP                   *string           `json:"azp"`
	TeamID                string            `json:"team_id"`
	KeyID                 string            `json:"key_id"`
	PrivateKey            string            `json:"private_key"`
}

// externalState holds the configured flow, or what the library refused while
// building it, and the stored transients by handle.
type externalState struct {
	flow    *external.Flow
	refusal error

	mu         sync.Mutex
	transients map[string]string
}

// rewriting sends each https request for a mapped host to its fake upstream,
// with the original host in X-Forwarded-Host. It rewrites scheme and
// authority only: a RoundTripper never follows redirects, and the base
// transport neither decompresses nor goes through a proxy.
type rewriting struct {
	h        *Handler
	upstream map[string]*url.URL
	base     http.RoundTripper
}

func (t *rewriting) RoundTrip(r *http.Request) (*http.Response, error) {
	target := t.upstream[r.URL.Host]
	if r.URL.Scheme != "https" || target == nil {
		t.h.recordUnmapped(r.URL.String())
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, errors.New("no fake upstream stands in for " + r.URL.Scheme + "://" + r.URL.Host)
	}
	out := r.Clone(r.Context())
	out.URL.Scheme, out.URL.Host, out.Host = target.Scheme, target.Host, ""
	out.Header.Set("X-Forwarded-Host", r.URL.Host)
	return t.base.RoundTrip(out)
}

func (h *Handler) recordUnmapped(target string) {
	h.unmappedMu.Lock()
	defer h.unmappedMu.Unlock()
	h.unmapped = append(h.unmapped, target)
}

func (h *Handler) takeUnmapped() []string {
	h.unmappedMu.Lock()
	defer h.unmappedMu.Unlock()
	taken := h.unmapped
	h.unmapped = nil
	return taken
}

func (h *Handler) buildExternal(c *externalConfig) (*externalState, error) {
	upstream := map[string]*url.URL{}
	for host, raw := range c.Upstream {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		upstream[host] = u
	}
	transport := &rewriting{h: h, upstream: upstream, base: &http.Transport{DisableCompression: true}}
	var secret oauth2.Secret
	if c.ClientSecret != nil {
		var err error
		if secret, err = oauth2.NewSecret(*c.ClientSecret); err != nil {
			return nil, err
		}
	}
	if c.AuthMethod != "" && c.Provider != "oidc" && c.Provider != "oauth2" {
		return nil, errors.New("token_endpoint_auth_method goes with provider: oidc or oauth2")
	}
	var provider external.Provider
	var err error
	switch c.Provider {
	case "oidc":
		if c.Issuer == nil {
			return nil, errors.New("external.issuer goes with provider: oidc")
		}
		provider, err = external.NewOIDCProvider(external.OIDCOptions{Issuer: *c.Issuer, ClientID: c.ClientID, ClientSecret: secret, TokenEndpointAuthMethod: c.AuthMethod, Scopes: c.Scopes, Clock: h.now, Transport: transport})
	case "oauth2":
		if c.AuthorizationEndpoint == nil || c.TokenEndpoint == nil {
			return nil, errors.New("provider: oauth2 needs authorization_endpoint and token_endpoint")
		}
		if c.RequireISS && c.Issuer == nil {
			return nil, errors.New("require_iss goes with issuer")
		}
		o := external.OAuth2Options{ID: "oauth2", DisplayName: "Example", AuthorizationEndpoint: *c.AuthorizationEndpoint, TokenEndpoint: *c.TokenEndpoint, ClientID: c.ClientID, ClientSecret: secret, TokenEndpointAuthMethod: c.AuthMethod, DefaultScopes: []string{"profile", "email"}, ScopeSeparator: c.ScopeSeparator, UsesPKCE: c.UsesPKCE, AuthorizationParams: c.AuthorizationParams, RequireIssuer: c.RequireISS, MapProfile: harnessProfile, Transport: transport}
		if c.Scopes != nil {
			o.DefaultScopes = c.Scopes
		}
		if c.UserInfoEndpoint != nil {
			o.UserInfoEndpoint = *c.UserInfoEndpoint
		}
		if c.Issuer != nil {
			o.Issuer = *c.Issuer
		}
		provider, err = external.NewOAuth2Provider(o)
	case "microsoft":
		if c.Audience == nil {
			return nil, errors.New("provider: microsoft needs audience")
		}
		provider, err = external.NewMicrosoftProvider(external.MicrosoftOptions{Audience: *c.Audience, ClientID: c.ClientID, ClientSecret: secret, Scopes: c.Scopes, Clock: h.now, Transport: transport})
	case "google":
		o := external.GoogleOptions{ClientID: c.ClientID, ClientSecret: secret, Scopes: c.Scopes, Clock: h.now, Transport: transport}
		if c.AZP != nil {
			switch *c.AZP {
			case "ignore":
				o.AllowCrossClientIdentity = true
			case "conditional":
			default:
				return nil, errors.New("external.azp " + *c.AZP + " is not served")
			}
		}
		provider, err = external.NewGoogleProvider(o)
	case "apple":
		key, keyErr := oauth2.NewSecret(c.PrivateKey)
		if keyErr != nil {
			return nil, errors.New("provider: apple needs team_id, key_id and private_key")
		}
		provider, err = external.NewAppleProvider(external.AppleOptions{AppleClientSecretOptions: external.AppleClientSecretOptions{TeamID: c.TeamID, KeyID: c.KeyID, ClientID: c.ClientID, PrivateKey: key, Clock: h.now}, Scopes: c.Scopes, Transport: transport})
	case "github":
		provider, err = external.NewGitHubProvider(external.GitHubOptions{ClientID: c.ClientID, ClientSecret: secret, Scopes: c.Scopes, Transport: transport})
	case "discord":
		provider, err = external.NewDiscordProvider(external.DiscordOptions{ClientID: c.ClientID, ClientSecret: secret, Scopes: c.Scopes, Transport: transport})
	default:
		return nil, errors.New("external.provider " + c.Provider + " is not served")
	}
	st := &externalState{transients: map[string]string{}}
	var refusal *external.Error
	if errors.As(err, &refusal) {
		st.refusal = err
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	opts := external.Options{Provider: provider, Clock: h.now}
	if c.MaxTransientAgeMS != nil {
		opts.MaxTransientAge = time.Duration(*c.MaxTransientAgeMS) * time.Millisecond
	}
	if st.flow, err = external.NewFlow(opts); err != nil {
		return nil, err
	}
	return st, nil
}

func (st *state) externalFlow() (*external.Flow, error) {
	switch {
	case st.external == nil:
		return nil, &badArgs{"configure external first"}
	case st.external.refusal != nil:
		return nil, st.external.refusal
	}
	return st.external.flow, nil
}

func (e *externalState) keep(stored string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	handle := "transient-" + strconv.Itoa(len(e.transients)+1)
	e.transients[handle] = stored
	return handle
}

func (e *externalState) stored(handle string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	stored, ok := e.transients[handle]
	if !ok {
		return "", &badArgs{"no transient " + handle}
	}
	return stored, nil
}

// splitURL is an authorization URL as scenarios read it: origin, path, and the
// query with repeated names as lists.
func splitURL(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	query := map[string]any{}
	for key, values := range u.Query() {
		if len(values) == 1 {
			query[key] = values[0]
		} else {
			query[key] = values
		}
	}
	return map[string]any{"origin": u.Scheme + "://" + u.Host, "path": u.Path, "query": query}, nil
}

var externalOps = map[string]opFunc{
	"external.start": op(func(ctx context.Context, st *state, a struct {
		RedirectURI string    `json:"redirect_uri"`
		Scopes      *[]string `json:"scopes"`
		Prompt      *string   `json:"prompt"`
	}) (any, error) {
		flow, err := st.externalFlow()
		if err != nil {
			return nil, err
		}
		o := external.StartOptions{RedirectURI: a.RedirectURI}
		if a.Scopes != nil {
			o.Scopes = *a.Scopes
		}
		if a.Prompt != nil {
			o.Prompt = *a.Prompt
		}
		started, err := flow.Start(ctx, o)
		if err != nil {
			return nil, err
		}
		stored, err := json.Marshal(started.Transient.Stored())
		if err != nil {
			return nil, err
		}
		u, err := splitURL(started.URL)
		if err != nil {
			return nil, err
		}
		return map[string]any{"url": u, "transient": st.external.keep(string(stored))}, nil
	}),
	"external.finish": op(func(ctx context.Context, st *state, a struct {
		Params    map[string]json.RawMessage `json:"params"`
		Transient string                     `json:"transient"`
	}) (any, error) {
		flow, err := st.externalFlow()
		if err != nil {
			return nil, err
		}
		q := url.Values{}
		for key, value := range a.Params {
			var one string
			var many []string
			if json.Unmarshal(value, &one) == nil {
				q.Add(key, one)
			} else if json.Unmarshal(value, &many) == nil {
				q[key] = append(q[key], many...)
			} else {
				return nil, &badArgs{"params must map names to strings or lists of strings"}
			}
		}
		stored, err := st.external.stored(a.Transient)
		if err != nil {
			return nil, err
		}
		var form external.StoredTransient
		if err := json.Unmarshal([]byte(stored), &form); err != nil {
			return nil, err
		}
		transient, err := form.Restore()
		if err != nil {
			return nil, err
		}
		profile, err := flow.Finish(ctx, q, transient)
		if err != nil {
			return nil, err
		}
		rawClaims := profile.Raw
		if rawClaims == nil {
			rawClaims = map[string]json.RawMessage{}
		}
		return map[string]any{
			"provider": profile.Provider, "subject": profile.Subject, "email": nullable(profile.Email), "email_verified": profile.EmailVerified,
			"name": nullable(profile.Name), "given_name": nullable(profile.GivenName), "family_name": nullable(profile.FamilyName), "picture": nullable(profile.Picture),
			"raw": rawClaims,
		}, nil
	}),
	"external.alter_transient": op(func(_ context.Context, st *state, a struct {
		Transient string                     `json:"transient"`
		Set       map[string]json.RawMessage `json:"set"`
	}) (any, error) {
		if st.external == nil {
			return nil, &badArgs{"configure external first"}
		}
		stored, err := st.external.stored(a.Transient)
		if err != nil {
			return nil, err
		}
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal([]byte(stored), &fields); err != nil {
			return nil, err
		}
		for key, value := range a.Set {
			fields[key] = value
		}
		altered, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		return map[string]any{"transient": st.external.keep(string(altered))}, nil
	}),
}

func init() {
	for name, op := range externalOps {
		ops[name] = op
	}
}

// harnessProfile is the fixed profile mapping conformance/HARNESS.md gives
// provider: oauth2: id (a string, or an integer as its decimal text) is the
// subject, and the string members and a boolean email_verified pass through.
func harnessProfile(_ context.Context, raw map[string]json.RawMessage, _ external.TokenResult) (*external.Profile, error) {
	text := func(name string) string {
		var value string
		_ = json.Unmarshal(raw[name], &value)
		return value
	}
	subject := text("id")
	if subject == "" {
		var id json.Number
		if decoder := json.NewDecoder(bytes.NewReader(raw["id"])); decoder.Decode(&id) == nil {
			if n, err := id.Int64(); err == nil {
				subject = strconv.FormatInt(n, 10)
			}
		}
	}
	var verified bool
	_ = json.Unmarshal(raw["email_verified"], &verified)
	return &external.Profile{Subject: subject, Email: text("email"), EmailVerified: verified, Name: text("name"), GivenName: text("given_name"), FamilyName: text("family_name"), Picture: text("picture")}, nil
}
