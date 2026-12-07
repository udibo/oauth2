// Package external drives authorization-code sign-in with external identity providers.
package external

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

const DefaultMaxTransientAge = 10 * time.Minute

type ErrorCode string

const (
	Configuration    ErrorCode = "configuration"
	ProviderError    ErrorCode = "provider_error"
	InvalidCallback  ErrorCode = "invalid_callback"
	StateMismatch    ErrorCode = "state_mismatch"
	TransientExpired ErrorCode = "transient_expired"
	NonceMismatch    ErrorCode = "nonce_mismatch"
)

// Error describes a provider failure without exposing authorization codes or tokens.
type Error struct {
	Provider string
	Code     ErrorCode
	Message  string
}

func (e *Error) Error() string { return "[" + e.Provider + "] " + e.Message }

// Profile identifies a user by the pair (Provider, Subject).
type Profile struct {
	Provider, Subject, Email, Name, GivenName, FamilyName, Picture string
	EmailVerified                                                  bool
	Raw                                                            map[string]json.RawMessage
}

// Transient is private to the initiating browser. Keep it in a server-side
// session or sealed cookie, written as [Transient.Stored] and read back with
// [StoredTransient.Restore].
type Transient struct {
	State        string
	CodeVerifier oauth2.Secret
	Nonce        string
	Provider     string
	RedirectURI  string
	CreatedAt    int64
}

// StoredTransient is the JSON form of a [Transient], with its verifier as
// plain text. Its JSON field names match the TypeScript record.
type StoredTransient struct {
	State        string `json:"state"`
	CodeVerifier string `json:"codeVerifier,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	Provider     string `json:"provider"`
	RedirectURI  string `json:"redirectUri"`
	CreatedAt    int64  `json:"createdAt"`
}

// Stored exposes the verifier for a store to write.
func (t Transient) Stored() StoredTransient {
	return StoredTransient{State: t.State, CodeVerifier: t.CodeVerifier.Expose(), Nonce: t.Nonce, Provider: t.Provider, RedirectURI: t.RedirectURI, CreatedAt: t.CreatedAt}
}

// Restore wraps the verifier again, refusing [oauth2.SecretPlaceholder].
func (t StoredTransient) Restore() (Transient, error) {
	verifier, err := oauth2.NewSecret(t.CodeVerifier)
	if err != nil {
		return Transient{}, err
	}
	return Transient{State: t.State, CodeVerifier: verifier, Nonce: t.Nonce, Provider: t.Provider, RedirectURI: t.RedirectURI, CreatedAt: t.CreatedAt}, nil
}

type ProviderInfo struct {
	ID, DisplayName     string
	DefaultScopes       []string
	UsesPKCE, UsesNonce bool
}

type AuthorizationInput struct {
	RedirectURI, State, CodeChallenge, Nonce, Prompt string
	Scopes                                           []string
}

type ProfileInput struct {
	Code, RedirectURI, CodeVerifier, Nonce string
	// Issuer is the RFC 9207 response parameter, or nil when omitted.
	Issuer *string
}

// Provider builds a redirect and exchanges a code for a verified identity.
// FetchProfile must check the response issuer before exchange and verify any
// requested nonce before returning claims.
type Provider interface {
	Info() ProviderInfo
	AuthorizationURL(context.Context, AuthorizationInput) (string, error)
	FetchProfile(context.Context, ProfileInput) (*Profile, error)
}

type Options struct {
	Provider        Provider
	Clock           oauth2.Clock
	MaxTransientAge time.Duration
}

type Flow struct {
	options Options
	info    ProviderInfo
}

func NewFlow(o Options) (*Flow, error) {
	if o.Provider == nil || o.Clock == nil || o.MaxTransientAge < 0 {
		return nil, errors.New("external sign-in requires a provider, a clock and a nonnegative transient lifetime")
	}
	info := o.Provider.Info()
	if info.ID == "" {
		return nil, errors.New("missing external provider ID")
	}
	info.DefaultScopes = slices.Clone(info.DefaultScopes)
	if o.MaxTransientAge == 0 {
		o.MaxTransientAge = DefaultMaxTransientAge
	}
	return &Flow{options: o, info: info}, nil
}

type StartOptions struct {
	RedirectURI, Prompt string
	Scopes              []string
}
type StartResult struct {
	URL       string
	Transient Transient
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "#\\")
}

func (f *Flow) Start(ctx context.Context, o StartOptions) (*StartResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !httpsURL(o.RedirectURI) {
		return nil, &Error{f.info.ID, Configuration, "register an HTTPS callback URI"}
	}
	scopes := o.Scopes
	if scopes == nil {
		scopes = f.info.DefaultScopes
	}
	state := oauth2.NewVerifier()
	tr := Transient{State: state, Provider: f.info.ID, RedirectURI: o.RedirectURI}
	input := AuthorizationInput{RedirectURI: o.RedirectURI, State: state, Scopes: slices.Clone(scopes), Prompt: o.Prompt}
	if f.info.UsesPKCE {
		tr.CodeVerifier = oauth2.MustSecret(oauth2.NewVerifier())
		input.CodeChallenge = oauth2.S256Challenge(tr.CodeVerifier.Expose())
	}
	if f.info.UsesNonce {
		tr.Nonce = oauth2.NewVerifier()
		input.Nonce = tr.Nonce
	}
	target, err := f.options.Provider.AuthorizationURL(ctx, input)
	if err != nil {
		return nil, err
	}
	if !httpsURL(target) {
		return nil, &Error{f.info.ID, Configuration, "provider returned an invalid HTTPS authorization URL"}
	}
	tr.CreatedAt = f.options.Clock().UnixMilli()
	return &StartResult{URL: target, Transient: tr}, nil
}

// Finish accepts a callback's parsed parameters and the browser's private record.
func (f *Flow) Finish(ctx context.Context, q url.Values, tr Transient) (*Profile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := f.info.ID
	if tr.Provider != id {
		return nil, &Error{id, Configuration, "sign-in attempt belongs to another provider"}
	}
	now := f.options.Clock()
	created := time.UnixMilli(tr.CreatedAt)
	if now.Before(created) || !now.Before(created.Add(f.options.MaxTransientAge)) {
		return nil, &Error{id, TransientExpired, "sign-in attempt is outside its lifetime"}
	}
	if !httpsURL(tr.RedirectURI) || f.info.UsesPKCE && !oauth2.ValidVerifier(tr.CodeVerifier.Expose()) || f.info.UsesNonce && tr.Nonce == "" {
		return nil, &Error{id, InvalidCallback, "sign-in attempt is missing its callback binding"}
	}
	for _, k := range []string{"state", "code", "iss", "error", "error_description"} {
		if len(q[k]) > 1 {
			return nil, &Error{id, InvalidCallback, "callback repeats " + k}
		}
	}
	if q.Get("state") == "" {
		return nil, &Error{id, InvalidCallback, "callback has no state"}
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(tr.State)) != 1 {
		return nil, &Error{id, StateMismatch, "callback state does not match the browser's sign-in attempt"}
	}
	if q.Has("error") {
		return nil, &Error{id, ProviderError, "provider declined the authorization request"}
	}
	if q.Get("code") == "" {
		return nil, &Error{id, InvalidCallback, "callback has no authorization code"}
	}
	input := ProfileInput{Code: q.Get("code"), RedirectURI: tr.RedirectURI, CodeVerifier: tr.CodeVerifier.Expose(), Nonce: tr.Nonce}
	if q.Has("iss") {
		iss := q.Get("iss")
		if iss == "" {
			return nil, &Error{id, InvalidCallback, "callback has an empty issuer"}
		}
		input.Issuer = &iss
	}
	profile, err := f.options.Provider.FetchProfile(ctx, input)
	if err != nil {
		return nil, err
	}
	if profile == nil || profile.Provider != id || profile.Subject == "" {
		return nil, &Error{id, ProviderError, "provider returned an invalid account identity"}
	}
	return profile, nil
}
