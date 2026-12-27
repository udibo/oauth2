package oauth2

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"slices"
	"time"
)

// DeviceAuthorizationStore reserves a poll before any signing or token write.
// PollDevice checks the owning client, expiry and throttling atomically and
// records the poll even if issuance later fails. Pending, denied, expired and
// early polls return their protocol errors.
type DeviceAuthorizationStore interface {
	DeviceCodeTokenStore
	SaveDeviceAuthorization(context.Context, DeviceAuthorization) error
	PollDevice(ctx context.Context, key DeviceKey, clientID string) (*DeviceAuthorization, error)
	ConsumeDeviceAuthorization(context.Context, DeviceKey) (bool, error)
}

// DeviceCodeGrant sends the user to the host's authenticated consent page.
// Lifetime is required in positive whole seconds. Interval defaults to five seconds.
type DeviceCodeGrant struct {
	GrantSettings
	VerificationURI    string
	Lifetime, Interval time.Duration
}

// GrantType returns DeviceCodeGrantType.
func (DeviceCodeGrant) GrantType() GrantType { return DeviceCodeGrantType }

func (s *AuthorizationServer) startDevice(ctx context.Context, c *AuthenticatedClient, form url.Values) (map[string]any, error) {
	if !slices.Contains(c.Registration.GrantTypes, DeviceCodeGrantType) {
		return nil, oauthFailure("unauthorized_client")
	}
	if form.Has("resource") && s.options.Services.ResourcePolicy != nil {
		return nil, oauthFailure("invalid_target")
	}
	scope, err := scopeParameter(form)
	if err != nil {
		return nil, err
	}
	if s.scopes.Present() && !s.scopes.Contains(scope) {
		return nil, oauthFailure("invalid_scope")
	}
	grant := s.options.DeviceCode
	// Eight random base32 symbols provide 40 bits in a human-entered code.
	raw := make([]byte, 8)
	rand.Read(raw)
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	for i, b := range raw {
		raw[i] = alphabet[b&31]
	}
	userCode := string(raw[:4]) + "-" + string(raw[4:])
	d := DeviceAuthorization{GrantSubject: GrantSubject{Client: c.Registration.Client, Scope: scope}, DeviceCode: secret(randomCredential()), UserCode: secret(userCode), ExpiresAt: s.options.Services.Clock().Add(grant.Lifetime), Interval: grant.Interval}
	if err := s.options.Services.DeviceCodes.SaveDeviceAuthorization(ctx, d); err != nil {
		return nil, err
	}
	return map[string]any{"device_code": d.DeviceCode.Expose(), "user_code": d.UserCode.Expose(), "expires_in": int64(grant.Lifetime / time.Second), "interval": int64(grant.Interval / time.Second), "verification_uri": grant.VerificationURI}, nil
}

// Exchange redeems an approved device code, answering authorization_pending,
// slow_down, access_denied or expired_token until then.
func (g DeviceCodeGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	presented := r.Form.Get("device_code")
	if presented == "" {
		return nil, oauthFailure("invalid_request")
	}
	if IsSecretPlaceholder(presented) {
		return nil, oauthFailure("invalid_grant")
	}
	store := s.DeviceCodes
	key := ByDeviceCode(presented)
	id := c.Registration.Client.ClientID()
	d, err := store.PollDevice(ctx, key, id)
	if err != nil {
		return nil, err
	}
	if d == nil || d.User == nil || !d.Authorized || d.Denied || d.Client == nil || d.Client.ClientID() != id || StoredExpired(s.Clock(), &d.ExpiresAt, 0) {
		return nil, oauthFailure("invalid_grant")
	}
	collision, err := s.Clients.LookupClient(ctx, d.User.UserID())
	if err != nil {
		return nil, err
	}
	if collision != nil {
		return nil, errors.New("user ID collides with a registered client")
	}
	consume := func(cause error) (*Token, error) {
		_, err := store.ConsumeDeviceAuthorization(ctx, key)
		if err != nil {
			return nil, err
		}
		return nil, cause
	}
	sub := d.GrantSubject
	sub.Scope, err = approvedBoundScope(ctx, s.Policy, sub)
	if err != nil {
		if ProtocolError(err).Code() == "invalid_scope" {
			return consume(err)
		}
		return nil, err
	}
	t, err := s.GenerateToken(ctx, AccessTokenRequest{GrantSubject: sub, Confirmation: r.Confirmation}, TokenGenerationOptions{AllowRefresh: g.allowsRefresh(s, c)})
	if err != nil {
		return nil, err
	}
	if err := r.PrepareResponse(t); err != nil {
		return nil, err
	}
	result, err := SettleCodeExchange(store.ExchangeDeviceCode(ctx, presented, *d, *t))
	if err != nil {
		return nil, err
	}
	switch result.Kind {
	case Claimed:
		return nil, oauthFailure("invalid_grant")
	case Refused:
		return consume(result.Refusal)
	}
	saved := result.Token
	if saved.User == nil || saved.User.UserID() != d.User.UserID() || saved.Client == nil || saved.Client.ClientID() != id || !sub.Scope.Contains(saved.Scope) || saved.Resource != "" || r.Confirmation != nil && (saved.Confirmation == nil || *r.Confirmation != *saved.Confirmation) {
		if saved.Refresh != nil && saved.Refresh.FamilyID != "" {
			_, err = store.RevokeFamily(ctx, saved.Refresh.FamilyID)
		} else {
			_, err = store.Revoke(ctx, saved.AccessToken.Expose(), AccessTokenHint)
		}
		return nil, errors.Join(errors.New("device exchange discarded the approved grant"), err)
	}
	return saved, nil
}
