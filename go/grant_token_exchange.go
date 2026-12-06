package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	AccessTokenType = "urn:ietf:params:oauth:token-type:access_token"
)

// TokenExchangeContext describes the bounded delegation offered to the
// host's authorization policy. The result can only narrow the subject grant.
type TokenExchangeContext struct {
	GrantSubject
	SubjectToken, ActorToken *Token
	Actor                    *Actor
	Resource                 string
}
type TokenExchangeGrant struct {
	OnExchange func(context.Context, TokenExchangeEvent)
	MayAct     func(context.Context, TokenExchangeContext) (bool, error)
}

func (TokenExchangeGrant) GrantType() GrantType { return TokenExchangeGrantType }

func exchangeTarget(f url.Values) (string, error) {
	res, err := ResourceIndicator(f)
	if err != nil || !f.Has("audience") {
		return res, err
	}
	aud, err := ResourceIndicator(url.Values{"resource": f["audience"]})
	if err != nil || res != "" && res != aud {
		return "", oauthFailure("invalid_target")
	}
	return aud, nil
}

func exchangeInput(ctx context.Context, s ServerServices, value string, binding *Confirmation) (*Token, error) {
	t, err := s.Tokens.GetToken(ctx, value)
	if err != nil {
		return nil, err
	}
	if t == nil || t.Client == nil || StoredExpired(s.Clock(), t.ExpiresAt, 0) || t.Confirmation != nil && (binding == nil || binding.Thumbprint == "" || *binding != *t.Confirmation) {
		return nil, oauthFailure("invalid_grant")
	}
	if _, err := t.Subject(); err != nil {
		return nil, oauthFailure("invalid_grant")
	}
	return t, nil
}

func allowsActor(claim json.RawMessage, actor *Actor, issuer string) bool {
	if claim == nil {
		return true
	}
	fields, err := readMembers(claim)
	if err != nil {
		return false
	}
	for k, v := range fields {
		var want string
		switch k {
		case "sub":
			want = actor.Subject
		case "client_id":
			want = actor.ClientID
		case "iss":
			want = issuer
		default:
			return false
		}
		var got string
		if want == "" || json.Unmarshal(v, &got) != nil || got != want {
			return false
		}
	}
	return true
}
func validateSubjectJWT(s ServerServices, raw string, subject *Token, actor *Actor) error {
	if !strings.Contains(raw, ".") {
		return nil
	}
	if s.signingKeys == nil {
		return oauthFailure("invalid_grant")
	}
	jwt, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil || len(jwt.Signatures) != 1 {
		return oauthFailure("invalid_grant")
	}
	hdr := jwt.Signatures[0].Protected
	if hdr.ExtraHeaders["typ"] != "at+jwt" && hdr.ExtraHeaders["typ"] != "application/at+jwt" {
		return oauthFailure("invalid_grant")
	}
	for _, key := range s.signingKeys.keys {
		if key.KeyID != hdr.KeyID || key.Algorithm != hdr.Algorithm {
			continue
		}
		data, err := jwt.Verify(key.Public().Key)
		if err != nil {
			break
		}
		fields, err := readMembers(data)
		if err != nil || memberString(fields, "iss") != s.issuer || memberString(fields, "client_id") != subject.Client.ClientID() || memberString(fields, "sub") != subject.User.UserID() || JWTExpired(s.Clock(), fields["exp"], 0, true) || !allowsActor(fields["may_act"], actor, s.issuer) {
			break
		}
		return nil
	}
	return oauthFailure("invalid_grant")
}
func (g TokenExchangeGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (issued *Token, failure error) {
	event := TokenExchangeEvent{Client: c.Registration.Client}
	if g.OnExchange != nil {
		defer func() {
			if failure != nil {
				event.ErrorCode = ProtocolError(failure).Code()
			} else {
				event.Issued = true
				event.ExpiresAt = copyPtr(issued.ExpiresAt)
			}
			emitGrantEvent(ctx, g.OnExchange, event)
		}()
	}
	f := r.Form
	if c.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	value := f.Get("subject_token")
	if value == "" || f.Get("subject_token_type") != AccessTokenType || f.Has("requested_token_type") && f.Get("requested_token_type") != AccessTokenType || f.Has("actor_token") != f.Has("actor_token_type") || f.Has("actor_token") && (f.Get("actor_token") == "" || f.Get("actor_token_type") != AccessTokenType) {
		return nil, oauthFailure("invalid_request")
	}
	resource, err := exchangeTarget(f)
	if err != nil {
		return nil, err
	}
	subject, err := exchangeInput(ctx, s, value, r.Confirmation)
	if err != nil {
		return nil, err
	}
	event.User, event.SubjectClientID, event.ExchangedFrom = subject.User, subject.Client.ClientID(), digest(value)
	if subject.User == nil {
		return nil, oauthFailure("invalid_grant")
	}
	id := c.Registration.Client.ClientID()
	actor := &Actor{Subject: id, ClientID: id, Actor: subject.Actor}
	depth := 0
	for a := actor; a != nil; a = a.Actor {
		depth++
		if depth > 4 || a.Subject == "" || a.ClientID == "" {
			return nil, oauthFailure("invalid_grant")
		}
	}
	var actorToken *Token
	if f.Has("actor_token") {
		actorToken, err = exchangeInput(ctx, s, f.Get("actor_token"), r.Confirmation)
		if err != nil {
			return nil, err
		}
		if actorToken.Client.ClientID() != id || actorToken.Actor != nil || actorToken.ExchangedFrom != "" {
			return nil, oauthFailure("invalid_grant")
		}
		actor.Subject, err = actorToken.Subject()
		if err != nil {
			return nil, err
		}
	}
	// Copy only the validated, bounded chain for the observer.
	if g.OnExchange != nil {
		var tail **Actor = &event.Actor
		for a := actor; a != nil; a = a.Actor {
			*tail = &Actor{Subject: a.Subject, ClientID: a.ClientID}
			tail = &(*tail).Actor
		}
	}
	if !allowsActor(subject.Claims["may_act"], actor, s.issuer) {
		return nil, oauthFailure("invalid_grant")
	}
	if err := validateSubjectJWT(s, value, subject, actor); err != nil {
		return nil, err
	}
	scope := subject.Scope
	if f.Has("scope") {
		scope, err = r.RequestedScope()
		if err != nil {
			return nil, err
		}
	}
	event.Scope = scope
	if !subject.Scope.Contains(scope) || actorToken != nil && !actorToken.Scope.Contains(scope) {
		return nil, oauthFailure("invalid_scope")
	}
	sub := GrantSubject{Client: c.Registration.Client, User: subject.User, Scope: scope}
	sub.Scope, err = approvedBoundScope(ctx, s.Policy, sub)
	if err != nil {
		return nil, err
	}
	if resource != "" && s.ResourcePolicy == nil {
		return nil, oauthFailure("invalid_target")
	}
	if resource == "" {
		resource = subject.Resource
	}
	event.Resource, event.Scope = resource, sub.Scope
	if s.ResourcePolicy != nil {
		ok, err := s.ResourcePolicy(ctx, sub, resource, TokenExchangeGrantType)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, oauthFailure("invalid_target")
		}
	}
	if g.MayAct == nil {
		return nil, oauthFailure("invalid_grant")
	}
	input := TokenExchangeContext{GrantSubject: sub, SubjectToken: subject, ActorToken: actorToken, Actor: actor, Resource: resource}
	allowed, err := g.MayAct(ctx, input)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, oauthFailure("invalid_grant")
	}
	expiry, err := s.Policy.AccessTokenExpiresAt(ctx, sub)
	if err != nil {
		return nil, err
	}
	expiry = earlier(expiry, subject.ExpiresAt)
	if actorToken != nil {
		expiry = earlier(expiry, actorToken.ExpiresAt)
	}
	req := AccessTokenRequest{GrantSubject: sub, Resource: resource, Confirmation: r.Confirmation, Actor: actor, ExpiresAt: expiry}
	token, err := s.Generator.GenerateAccessToken(ctx, req)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, errors.New("empty exchanged credential")
	}
	t := &Token{AccessTokenRequest: req, AccessToken: token, ExchangedFrom: digest(value)}
	if err = s.Tokens.Save(ctx, *t); err != nil {
		return nil, err
	}
	got, err := s.Tokens.GetToken(ctx, token)
	if err != nil {
		return nil, err
	}
	if got == nil {
		return nil, oauthFailure("invalid_grant")
	}
	if got.Client == nil || got.Client.ClientID() != id || got.User == nil || got.User.UserID() != subject.User.UserID() || !got.Scope.Equal(sub.Scope) || !reflect.DeepEqual(got.Actor, t.Actor) || !reflect.DeepEqual(got.Confirmation, t.Confirmation) || got.Resource != t.Resource || got.ExchangedFrom != t.ExchangedFrom || got.Refresh != nil || expiry != nil && (got.ExpiresAt == nil || got.ExpiresAt.After(*expiry)) {
		_, err = s.Tokens.Revoke(ctx, token, AccessTokenHint)
		return nil, errors.Join(errors.New("store changed the delegated grant"), err)
	}
	return t, nil
}
