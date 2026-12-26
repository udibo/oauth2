package oauth2

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// A browser binding is a server-validated session secret. Combining it with
// the public state ensures another browser cannot even consume the request.
func (c *DirectClient) authRequestKey(browserBinding, redirect, state string) string {
	fields := []string{c.options.Issuer, c.options.ClientID, c.options.TokenEndpoint, redirect, browserBinding, state}
	var raw []byte
	for _, field := range fields {
		raw = binary.AppendUvarint(raw, uint64(len(field)))
		raw = append(raw, field...)
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

// StoredAuthorizationOptions records callback controls at sign-in. ReturnTo and
// ReplacesSession are host-supplied application values. Never trust them from
// the inbound callback URL.
type StoredAuthorizationOptions struct {
	Origin          string
	Scope           Scope
	Extra           map[string]string
	ReturnTo        string
	ReplacesSession Secret
	MaxAge          RecordedMaxAge
	ScopeForwarded  *bool
}

// AuthorizeStored persists the verifier before returning the authorization URL.
// The caller supplies a high-entropy binding from the initiating browser and
// supplies the same binding on callback. Keep it out of URLs and logs.
func (c *DirectClient) AuthorizeStored(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI string, scope Scope) (string, error) {
	return c.AuthorizeStoredWithOptions(ctx, store, browserBinding, redirectURI, StoredAuthorizationOptions{Scope: scope})
}

// AuthorizeStoredWithOptions is AuthorizeStored with extra authorization
// parameters, such as a prompt, a resource or a return path.
func (c *DirectClient) AuthorizeStoredWithOptions(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI string, o StoredAuthorizationOptions) (result string, failure error) {
	defer finishClientExchange(ctx, &failure)
	if store == nil || browserBinding == "" {
		return "", errors.New("authorization storage and browser binding required")
	}
	r, err := c.AuthorizeWithOptions(ctx, LoginOptions{RedirectURI: redirectURI, Origin: o.Origin, Scope: o.Scope, Extra: o.Extra, MaxAge: o.MaxAge})
	if err != nil {
		return "", err
	}
	p := r.pending
	key := c.authRequestKey(browserBinding, redirectURI, p.state)
	row := AuthRequestRecord{
		Binding: key, Issuer: p.issuer, AlternateIssuer: p.alternateIssuer, RequireIssuer: new(p.requireIssuer),
		CodeVerifier: secret(p.verifier), Scope: o.Scope.String(), MaxAge: p.maxAge, ReturnTo: o.ReturnTo, ReplacesSession: o.ReplacesSession,
		CreatedAt: p.expires.Add(-c.options.AuthRequestTTL).Truncate(time.Millisecond), ExpiresAt: new(p.expires.Truncate(time.Millisecond)),
	}
	if o.ScopeForwarded != nil {
		row.ScopeForwardedSet = true
		row.ScopeForwarded = *o.ScopeForwarded
	}
	if err = store.Set(ctx, key, row); err != nil {
		return "", err
	}
	return r.URL, nil
}

// CallbackStored redeems the initiating browser's request at most once,
// including when different client instances serve login and callback.
func (c *DirectClient) CallbackStored(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI, raw string) (*ClientToken, error) {
	return tokenOnly(c.CallbackStoredResult(ctx, store, browserBinding, redirectURI, raw))
}

// CallbackStoredResult returns the consumed request controls alongside the
// token response. The private PKCE verifier remains in the store boundary.
func (c *DirectClient) CallbackStoredResult(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI, raw string) (result *ClientExchange, failure error) {
	defer finishClientExchange(ctx, &failure)
	if store == nil || browserBinding == "" {
		return nil, errors.New("authorization storage and browser binding required")
	}
	q, err := callbackQuery(redirectURI, raw)
	if err != nil || !ValidVerifier(q.Get("state")) {
		return nil, ErrInvalidCallback
	}
	state := q.Get("state")
	key := c.authRequestKey(browserBinding, redirectURI, state)
	row, err := store.Take(ctx, key)
	if err != nil {
		return nil, err
	}
	if row == nil || row.Binding != key || row.Issuer == "" || strings.TrimSuffix(row.Issuer, "/") != strings.TrimSuffix(c.options.Issuer, "/") || row.RequireIssuer == nil || !ValidVerifier(row.CodeVerifier.Expose()) || !row.live(c.options.Clock()) {
		return nil, ErrInvalidCallback
	}
	p := &pendingAuthorization{client: c, state: state, verifier: row.CodeVerifier.Expose(), redirect: redirectURI, issuer: row.Issuer, alternateIssuer: row.AlternateIssuer, requireIssuer: *row.RequireIssuer, maxAge: row.MaxAge, expires: row.Expiry()}
	result, err = p.exchangeCallback(ctx, q)
	if err != nil {
		return nil, err
	}
	result.ReturnTo, result.ReplacesSession = row.ReturnTo, row.ReplacesSession
	if row.ScopeForwardedSet || row.ScopeForwarded {
		result.ScopeForwarded = new(row.ScopeForwarded)
	}
	return result, nil
}
