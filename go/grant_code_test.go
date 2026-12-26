package oauth2_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/udibo/oauth2/go"
)

type faultCodeStore struct {
	*oauth2.MemoryTokenStore
	fault               func() (oauth2.CodeExchange, error)
	commitBeforeFailure bool
	saved               *oauth2.Token
}

func (s *faultCodeStore) ExchangeCode(ctx context.Context, code string, record oauth2.AuthorizationCode, token oauth2.Token) (oauth2.CodeExchange, error) {
	if s.fault == nil || s.commitBeforeFailure {
		result, err := s.MemoryTokenStore.ExchangeCode(ctx, code, record, token)
		if err != nil || s.fault == nil {
			return result, err
		}
		s.saved = result.Token
	}
	return s.fault()
}

func TestGrantCodeExchangeRetry(t *testing.T) {
	denied, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_scope"})
	outage, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "temporarily_unavailable"})
	for _, tc := range []struct {
		name          string
		result        oauth2.CodeExchange
		failure       error
		commit, retry bool
		want          string
	}{
		{"refused", oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: denied}, nil, false, false, "invalid_scope"},
		{"store refused", oauth2.CodeExchange{}, denied, false, false, "invalid_scope"},
		{"store unavailable", oauth2.CodeExchange{}, outage, false, true, "temporarily_unavailable"},
		{"server refusal", oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: outage}, nil, false, true, "temporarily_unavailable"},
		{"wrapped refusal", oauth2.CodeExchange{}, fmt.Errorf("store: %w", denied), false, true, "server_error"},
		{"before commit", oauth2.CodeExchange{}, errors.New("connection lost"), false, true, "server_error"},
		{"after commit", oauth2.CodeExchange{}, errors.New("connection lost"), true, false, "server_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, sub, now := memoryFixture(t)
			store := &faultCodeStore{MemoryTokenStore: base, commitBeforeFailure: tc.commit, fault: func() (oauth2.CodeExchange, error) { return tc.result, tc.failure }}
			svc, client, request := prepareExchange(t, store, sub, now)
			issue := func() (*oauth2.Token, error) {
				return (oauth2.AuthorizationCodeGrant{}).Exchange(t.Context(), svc, client, request)
			}
			if token, err := issue(); token != nil || err == nil || oauth2.ProtocolError(err).Code() != tc.want {
				t.Fatalf("initial exchange got %v, %v", token, err)
			}
			store.fault = nil
			token, err := issue()
			if tc.retry {
				if token == nil || err != nil {
					t.Fatalf("retry failed: %v", err)
				}
			} else if token != nil || err == nil || oauth2.ProtocolError(err).Code() != "invalid_grant" {
				t.Fatal("spent credential redeemed on retry")
			}
			if tc.commit {
				if store.saved == nil {
					t.Fatal("fixture failed to commit")
				}
				got, err := base.GetToken(t.Context(), store.saved.AccessToken.Expose())
				if err != nil || got != nil {
					t.Fatal("authenticated replay left a token live")
				}
			}
		})
	}
}
func prepareExchange(t *testing.T, store *faultCodeStore, sub oauth2.GrantSubject, now oauth2.Clock) (oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) {
	t.Helper()
	verifier := oauth2.NewVerifier()
	redirect := "https://client.example/callback"
	code := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("presented"), Challenge: oauth2.S256Challenge(verifier), ChallengeMethod: "S256", RedirectURI: redirect, ExpiresAt: now().Add(time.Minute)}
	if err := store.SaveAuthorizationCode(t.Context(), code); err != nil {
		t.Fatal(err)
	}
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	svc := oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, RefreshTokens: store, Clock: now, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
	client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true, GrantTypes: []oauth2.GrantType{"authorization_code", "refresh_token"}}, Method: oauth2.AuthNone}
	return svc, client, oauth2.GrantRequest{Form: url.Values{"code": {code.Code.Expose()}, "code_verifier": {verifier}, "redirect_uri": {redirect}}}
}

func TestPublicCodeReplayAfterRotation(t *testing.T) {
	base, sub, now := memoryFixture(t)
	svc, c, r := prepareExchange(t, &faultCodeStore{MemoryTokenStore: base}, sub, now)
	grant := oauth2.AuthorizationCodeGrant{}
	ctx := t.Context()
	issued, err := grant.Exchange(ctx, svc, c, r)
	if err != nil || issued.Refresh == nil {
		t.Fatalf("issue: %v", err)
	}
	rotated, err := (oauth2.RefreshTokenGrant{}).Exchange(ctx, svc, c, oauth2.GrantRequest{Form: url.Values{"refresh_token": {issued.Refresh.Value.Expose()}}})
	if err != nil {
		t.Fatal(err)
	}
	verifier := r.Form.Get("code_verifier")
	for _, v := range []string{"", oauth2.NewVerifier(), verifier} {
		r.Form.Set("code_verifier", v)
		if tok, err := grant.Exchange(ctx, svc, c, r); err == nil || tok != nil || oauth2.ProtocolError(err).Code() != "invalid_grant" {
			t.Fatal("replayed code redeemed")
		}
		found, err := base.GetRefreshToken(ctx, rotated.Refresh.Value.Expose())
		if err != nil || (found == nil) != (v == verifier) {
			t.Fatalf("replay revoked wrong family: correct verifier %v", v == verifier)
		}
	}
}

type losingAudience struct {
	*oauth2.MemoryTokenStore
	last string
}

func (s *losingAudience) GetToken(ctx context.Context, key string) (*oauth2.Token, error) {
	t, err := s.MemoryTokenStore.GetToken(ctx, key)
	s.last = key
	if t != nil {
		t.Resource = ""
	}
	return t, err
}
func TestResourceBindingLostByAdapter(t *testing.T) {
	mem, sub, now := memoryFixture(t)
	store := &losingAudience{MemoryTokenStore: mem}
	policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	svc := oauth2.ServerServices{Clock: now, Tokens: store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}, ResourcePolicy: func(context.Context, oauth2.GrantSubject, string, oauth2.GrantType) (bool, error) { return true, nil }}
	c := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client}, Method: oauth2.AuthClientSecretBasic}
	got, err := (oauth2.ClientCredentialsGrant{}).Exchange(t.Context(), svc, c, oauth2.GrantRequest{Form: url.Values{"resource": {"urn:api:test"}}})
	if err == nil || got != nil || store.last == "" {
		t.Fatal("released credential that lost resource binding")
	}
	if tkn, err := mem.GetToken(t.Context(), store.last); err != nil || tkn != nil {
		t.Fatal("credential still active", err)
	}
}

func TestAuthorizationCodeGrantReplay(t *testing.T) {
	for _, tc := range []struct {
		id         string
		concurrent bool
	}{
		{"revokes-exchanged-token-codes-own", false}, {"leaves-no-live-token-code", true},
	} {
		t.Run("[contract:code-exchange/"+tc.id+"]", func(t *testing.T) {
			base, sub, clock := memoryFixture(t)
			s, c, r := prepareExchange(t, &faultCodeStore{MemoryTokenStore: base}, sub, clock)
			type result struct {
				token *oauth2.Token
				err   error
			}
			exchange := func(ctx context.Context) result {
				token, err := (oauth2.AuthorizationCodeGrant{}).Exchange(ctx, s, c, r)
				return result{token, err}
			}
			var a, b result
			if tc.concurrent {
				synctest.Test(t, func(t *testing.T) {
					store := &heldInsertStore{MemoryTokenStore: base}
					s.AuthorizationCodes = store
					reached, release := store.hold(false)
					release = sync.OnceFunc(release)
					defer release()
					first, second := make(chan result, 1), make(chan result, 1)
					go func() { first <- exchange(t.Context()) }()
					<-reached
					go func() { second <- exchange(t.Context()) }()
					synctest.Wait()
					select {
					case <-second:
						t.Fatal("replay finished before the first insertion committed")
					default:
					}
					ctx, cancel := context.WithCancel(t.Context())
					canceled := make(chan result, 1)
					go func() { canceled <- exchange(ctx) }()
					synctest.Wait()
					cancel()
					if got := <-canceled; !errors.Is(got.err, context.Canceled) || got.token != nil {
						t.Fatal("waiting exchange ignored cancellation", got.err)
					}
					release()
					a, b = <-first, <-second
				})
			} else {
				a = exchange(t.Context())
				b = exchange(t.Context())
			}
			if a.err != nil {
				a, b = b, a
			}
			if a.err != nil || a.token == nil || a.token.Refresh == nil || b.token != nil || b.err == nil || oauth2.ProtocolError(b.err).Code() != "invalid_grant" {
				t.Fatal("expected one issuance and one invalid grant", a.err, b.err)
			}
			if live, err := base.GetToken(t.Context(), a.token.AccessToken.Expose()); live != nil || err != nil {
				t.Fatal("access token survived code replay", err)
			}
			if live, err := base.GetRefreshToken(t.Context(), a.token.Refresh.Value.Expose()); live != nil || err != nil {
				t.Fatal("refresh token survived code replay", err)
			}
		})
	}
}

type ownerPolicy struct {
	oauth2.TokenPolicy
	seen []oauth2.User
}

func (p *ownerPolicy) AcceptedScope(ctx context.Context, sub oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	p.seen = append(p.seen, sub.User)
	return p.TokenPolicy.AcceptedScope(ctx, sub)
}
func (p *ownerPolicy) AccessTokenExpiresAt(ctx context.Context, sub oauth2.GrantSubject) (*time.Time, error) {
	p.seen = append(p.seen, sub.User)
	return p.TokenPolicy.AccessTokenExpiresAt(ctx, sub)
}

func TestClientCredentialsOwnerPolicy(t *testing.T) {
	mem, sub, clock := memoryFixture(t)
	p, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	policy := &ownerPolicy{TokenPolicy: p}
	s := oauth2.ServerServices{Clients: &authRegistry{}, Tokens: mem, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}, ResourcePolicy: func(_ context.Context, s oauth2.GrantSubject, resource string, grant oauth2.GrantType) (bool, error) {
		return s.User == sub.User && resource == "urn:api" && grant == "client_credentials", nil
	}}
	c := &oauth2.AuthenticatedClient{Method: oauth2.AuthClientSecretBasic, Registration: &oauth2.RegisteredClient{Client: sub.Client, Owner: sub.User}}
	req := oauth2.GrantRequest{Form: url.Values{"resource": {"urn:api"}}}
	g := oauth2.ClientCredentialsGrant{}
	token, err := g.Exchange(t.Context(), s, c, req)
	if err != nil || token == nil || token.User != sub.User || len(policy.seen) != 2 || policy.seen[0] != sub.User || policy.seen[1] != sub.User {
		t.Fatalf("owner missing from grant or policy: %v", err)
	}
	for _, id := range []string{"", "spa"} {
		c.Registration.Owner = applicationUser{id, "Invalid"}
		if token, err := g.Exchange(t.Context(), s, c, req); token != nil || err == nil || len(policy.seen) != 2 {
			t.Fatal("invalid owner reached issuance")
		}
	}
}
