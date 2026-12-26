package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type boundClients struct{}

func (*boundClients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	return &oauth2.RegisteredClient{Client: registeredClient(id), GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType, "urn:example:unbinding"}}, nil
}
func (*boundClients) VerifyClientSecret(context.Context, oauth2.Client, string) (bool, error) {
	return true, nil
}

// readFault changes what a store returns for tokens issued after the parent.
type readFault struct {
	*oauth2.MemoryTokenStore
	access, refresh func(*oauth2.Token) *oauth2.Token
	issued          string
	revokeError     error
}

func (s *readFault) Revoke(ctx context.Context, value string, hint oauth2.TokenHint) (bool, error) {
	revoked, err := s.MemoryTokenStore.Revoke(ctx, value, hint)
	return revoked, errors.Join(err, s.revokeError)
}

func (s *readFault) RevokeFamily(ctx context.Context, id string) (bool, error) {
	revoked, err := s.MemoryTokenStore.RevokeFamily(ctx, id)
	return revoked, errors.Join(err, s.revokeError)
}

func (s *readFault) GetToken(ctx context.Context, value string) (*oauth2.Token, error) {
	s.issued = value
	t, err := s.MemoryTokenStore.GetToken(ctx, value)
	return s.access(t), err
}

func (s *readFault) GetRefreshToken(ctx context.Context, value string) (*oauth2.Token, error) {
	t, err := s.MemoryTokenStore.GetRefreshToken(ctx, value)
	if value == "parent-refresh" {
		return t, err
	}
	return s.refresh(t), err
}

func TestDPoPBindingIsReadBackFromStorage(t *testing.T) {
	keep := func(t *oauth2.Token) *oauth2.Token { return t }
	lose := func(*oauth2.Token) *oauth2.Token { return nil }
	unbind := func(t *oauth2.Token) *oauth2.Token {
		if t != nil {
			t.Confirmation = nil
		}
		return t
	}
	rekey := func(t *oauth2.Token) *oauth2.Token {
		t.Confirmation = &oauth2.Confirmation{Thumbprint: strings.Repeat("A", 43)}
		return t
	}
	verifier := oauth2.NewVerifier()
	code := "grant_type=authorization_code&code=presented&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_verifier=" + verifier
	unbinding := &funcGrant{name: "urn:example:unbinding", fn: func(ctx context.Context, s oauth2.ServerServices, c *oauth2.AuthenticatedClient, _ oauth2.GrantRequest) (*oauth2.Token, error) {
		tok, err := s.GenerateToken(ctx, oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: c.Registration.Client}}, oauth2.TokenGenerationOptions{})
		if err != nil {
			return nil, err
		}
		s.Tokens.(*readFault).issued = tok.AccessToken.Expose()
		return tok, s.Tokens.Save(ctx, *tok)
	}}
	const refresh, machine = "grant_type=refresh_token&refresh_token=parent-refresh", "grant_type=client_credentials"
	for name, tc := range map[string]struct {
		body            string
		access, refresh func(*oauth2.Token) *oauth2.Token
		status          int
		code            string
		revokeError     error
	}{
		"kept":                                {refresh, keep, keep, 200, "", nil},
		"access unbound":                      {refresh, unbind, keep, 500, "server_error", nil},
		"access bound to other key":           {refresh, rekey, keep, 500, "server_error", nil},
		"refresh unbound":                     {refresh, keep, unbind, 500, "server_error", nil},
		"pair gone":                           {refresh, lose, lose, 400, "invalid_grant", nil},
		"refresh gone":                        {refresh, keep, lose, 400, "invalid_grant", nil},
		"gone and unbound":                    {refresh, lose, unbind, 500, "server_error", nil},
		"code kept":                           {code, keep, keep, 200, "", nil},
		"code gone":                           {code, lose, lose, 400, "invalid_grant", nil},
		"custom grant unbound":                {"grant_type=urn:example:unbinding", keep, keep, 500, "server_error", nil},
		"machine kept":                        {machine, keep, keep, 200, "", nil},
		"machine unbound":                     {machine, unbind, keep, 500, "server_error", nil},
		"machine gone":                        {machine, lose, keep, 500, "server_error", nil},
		"access unbound, revocation canceled": {refresh, unbind, keep, 500, "server_error", context.Canceled},
		"custom grant unbound, revocation canceled": {"grant_type=urn:example:unbinding", keep, keep, 500, "server_error", context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			mem, sub, clock := memoryFixture(t)
			key, err := oauth2.NewDPoPKey()
			if err != nil {
				t.Fatal(err)
			}
			parent := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, Confirmation: &oauth2.Confirmation{Thumbprint: key.Thumbprint()}}, AccessToken: oauth2.MustSecret("parent-access"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("parent-refresh"), FamilyID: "family", FamilyCreatedAt: new(clock())}}
			if err := mem.Save(t.Context(), parent); err != nil {
				t.Fatal(err)
			}
			if err := mem.SaveAuthorizationCode(t.Context(), oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("presented"), Challenge: oauth2.S256Challenge(verifier), ChallengeMethod: "S256", RedirectURI: "https://client.example/callback", ExpiresAt: clock().Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			store := &readFault{MemoryTokenStore: mem, access: tc.access, refresh: tc.refresh, revokeError: tc.revokeError}
			server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, RefreshTokens: store, AuthorizationCodes: store, Clients: &boundClients{}, Clock: clock}, RefreshToken: &oauth2.RefreshTokenGrant{}, AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
				return oauth2.AuthorizationApproval{}, nil
			}}, Extras: []oauth2.ServerGrant{unbinding}, ClientCredentials: &oauth2.ClientCredentialsGrant{}, Replay: oauth2.NewMemoryDPoPReplayStore(clock)})
			if err != nil {
				t.Fatal(err)
			}
			proof, err := key.Proof(clock, "POST", "https://issuer.example/token", "", "")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "https://issuer.example/token", strings.NewReader(tc.body))
			r.SetBasicAuth("app", "secret")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("DPoP", proof)
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if code, _ := body["error"].(string); w.Code != tc.status || code != tc.code || (body["access_token"] == nil) != (tc.code != "") {
				t.Fatal(w.Code, w.Body.String())
			}
			live, err := mem.GetToken(t.Context(), store.issued)
			if err != nil || store.issued == "" || (live != nil) != (tc.code == "") {
				t.Fatal("refused token left live, or issued one revoked", live, err)
			}
		})
	}
}
