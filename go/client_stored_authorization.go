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

// AuthorizeStored persists the verifier before returning the authorization URL.
// The caller supplies a high-entropy binding from the initiating browser and
// supplies the same binding on callback. Keep it out of URLs and logs.
func (c *DirectClient) AuthorizeStored(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI string, scope Scope) (result string, failure error) {
	defer finishClientExchange(ctx, &failure)
	if store == nil || browserBinding == "" {
		return "", errors.New("authorization storage and browser binding required")
	}
	r, err := c.Authorize(ctx, redirectURI, scope)
	if err != nil {
		return "", err
	}
	p := r.pending
	key := c.authRequestKey(browserBinding, redirectURI, p.state)
	row := AuthRequestRecord{
		Binding: key, Issuer: p.issuer, RequireIssuer: new(p.requireIssuer),
		CodeVerifier: p.verifier, Scope: scope.String(), MaxAge: NoMaxAgeRequested(),
		CreatedAt: p.expires.Add(-authRequestLifetime).UnixMilli(),
	}
	if err = store.Set(ctx, key, row); err != nil {
		return "", err
	}
	return r.URL, nil
}

// CallbackStored redeems the initiating browser's request at most once,
// including when different client instances serve login and callback.
func (c *DirectClient) CallbackStored(ctx context.Context, store AuthRequestStorage, browserBinding, redirectURI, raw string) (result *ClientToken, failure error) {
	defer finishClientExchange(ctx, &failure)
	if store == nil || browserBinding == "" {
		return nil, errors.New("authorization storage and browser binding required")
	}
	q, err := callbackQuery(redirectURI, raw)
	if err != nil || !ValidVerifier(q.Get("state")) {
		return nil, errors.New("invalid callback")
	}
	state := q.Get("state")
	key := c.authRequestKey(browserBinding, redirectURI, state)
	row, err := store.Take(ctx, key)
	if err != nil {
		return nil, err
	}
	if row == nil || row.Binding != key || row.Issuer == "" || strings.TrimSuffix(row.Issuer, "/") != strings.TrimSuffix(c.options.Issuer, "/") || row.RequireIssuer == nil || !ValidVerifier(row.CodeVerifier) || !row.live(c.options.Clock()) {
		return nil, errors.New("invalid or expired authorization request")
	}
	p := &pendingAuthorization{client: c, state: state, verifier: row.CodeVerifier, redirect: redirectURI, issuer: row.Issuer, requireIssuer: *row.RequireIssuer, expires: time.UnixMilli(row.CreatedAt).Add(authRequestLifetime)}
	return p.exchangeCallback(ctx, q)
}
