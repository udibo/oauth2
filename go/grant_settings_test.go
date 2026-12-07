package oauth2_test

import (
	"context"
	"errors"
	"github.com/udibo/oauth2/go"
	"net/http"
	"net/url"
	"testing"
)

func TestApprovedCodeAndGrantRefreshSettings(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	grant := oauth2.AuthorizationCodeGrant{GrantSettings: oauth2.GrantSettings{DisableRefresh: true}, Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		t.Fatal("unexpected interactive handler")
		return oauth2.AuthorizationApproval{}, nil
	}, ResourcePolicy: func(_ context.Context, _ oauth2.GrantSubject, res string, _ oauth2.GrantType) (bool, error) {
		return res == "https://api.example", nil
	}}
	clients := &browserClients{}
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", AuthorizationCode: &grant, Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: clients, Clock: clock}, IsPublicSuffix: oauth2.IsPublicSuffix}
	issuer, err := oauth2.NewAuthorizationServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oauth2.NewVerifier()
	approved := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("caller-chosen"), Resource: "https://api.example", RedirectURI: "https://preview-one.example.org/cb", Challenge: oauth2.S256Challenge(verifier), Nonce: "pinned"}
	ctx := t.Context()
	code, err := issuer.GenerateAuthorizationCode(ctx, approved)
	if err != nil || code.Code.Equal(approved.Code) || code.Code.Expose() == "" || code.ExpiresAt.IsZero() || code.ChallengeMethod != "S256" {
		t.Fatal(code, err)
	}
	reg, err := clients.LookupClient(ctx, sub.Client.ClientID())
	if err != nil {
		t.Fatal(err)
	}
	reg.GrantTypes = append(reg.GrantTypes, oauth2.RefreshTokenGrantType)
	policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	services := oauth2.ServerServices{Clock: clock, AuthorizationCodes: store, RefreshTokens: store, Tokens: store, Generator: oauth2.OpaqueTokenGenerator{}, Policy: policy}
	tok, err := grant.Exchange(ctx, services, &oauth2.AuthenticatedClient{Method: oauth2.AuthNone, Registration: reg}, oauth2.GrantRequest{Form: url.Values{"code": {code.Code.Expose()}, "redirect_uri": {approved.RedirectURI}, "code_verifier": {verifier}}})
	if err != nil || tok.Refresh != nil || tok.Resource != approved.Resource || tok.Nonce != approved.Nonce {
		t.Fatal(tok, err)
	}
	for _, bad := range []func(*oauth2.AuthorizationCode){func(c *oauth2.AuthorizationCode) { c.RedirectURI = "https://another.example/cb" }, func(c *oauth2.AuthorizationCode) { c.Challenge = "" }, func(c *oauth2.AuthorizationCode) { c.Resource = "https://other.example" }, func(c *oauth2.AuthorizationCode) { c.User = nil }} {
		copy := approved
		bad(&copy)
		if _, e := issuer.GenerateAuthorizationCode(ctx, copy); e == nil {
			t.Fatal("accepted invalid approval")
		}
	}
}

func TestExtraGrantServiceValidation(t *testing.T) {
	store, _, clock := memoryFixture(t)
	g := &extensionGrant{name: "urn:example:grant"}
	missing := errors.New("missing adapter")
	called := 0
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Clock: clock, Clients: &authRegistry{}, Tokens: store}, Extras: []oauth2.ServerGrant{g}, ExtraGrantResponses: map[oauth2.GrantType]oauth2.GrantResponseOptions{g.name: {IssuedTokenType: "urn:example:result", ValidateServices: func(s oauth2.ServerServices) error {
		called++
		if s.Policy == nil || s.Generator == nil {
			t.Fatal("unresolved services")
		}
		return missing
	}}}}
	if _, e := oauth2.NewAuthorizationServer(opts); !errors.Is(e, missing) || called != 1 {
		t.Fatal(called, e)
	}
	opts.ExtraGrantResponses[g.name] = oauth2.GrantResponseOptions{IssuedTokenType: "invalid value"}
	if _, e := oauth2.NewAuthorizationServer(opts); e == nil {
		t.Fatal("accepted invalid token type")
	}
}

func TestDelegatedAuthorizationCodeBinding(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	sub.Scope, _ = oauth2.NewScope("read", "offline_access")
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: &browserClients{}, Clock: clock}, IsPublicSuffix: oauth2.IsPublicSuffix,
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			t.Fatal("unexpected login")
			return oauth2.AuthorizationApproval{}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := &oauth2.Actor{Subject: "delegate", ClientID: "console"}
	r := oauth2.AuthorizationCode{GrantSubject: sub, Actor: actor, RedirectURI: "https://preview-one.example.org/cb", Challenge: oauth2.S256Challenge(oauth2.NewVerifier())}
	for range 7 {
		r.Actor = &oauth2.Actor{Subject: "outer", ClientID: "agent", Actor: r.Actor}
	}
	code, err := server.GenerateAuthorizationCode(t.Context(), r)
	if err != nil || code.Scope.String() != "read" || sub.Scope.String() != "read offline_access" {
		t.Fatal("delegated code scope", err)
	}
	actor.Subject = "changed"
	code.Actor.Subject = "modified"
	stored, err := store.GetAuthorizationCode(t.Context(), code.Code.Expose())
	if err != nil || stored == nil || stored.Actor.Subject != "outer" {
		t.Fatal("mutable actor at store boundary", err)
	}
	leaf := stored.Actor
	for leaf.Actor != nil {
		leaf = leaf.Actor
	}
	if leaf.Subject != "delegate" {
		t.Fatal("shared nested actor")
	}
	tooDeep := &oauth2.Actor{Subject: "extra", ClientID: "agent", Actor: r.Actor}
	cycle := &oauth2.Actor{Subject: "cycle", ClientID: "agent"}
	cycle.Actor = cycle
	for _, invalid := range []*oauth2.Actor{tooDeep, cycle, {Subject: "missing client"}, {ClientID: "missing subject"}} {
		r.Actor = invalid
		if got, err := server.GenerateAuthorizationCode(t.Context(), r); err == nil || got != nil {
			t.Fatal("accepted malformed actor")
		}
	}
}
