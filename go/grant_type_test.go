package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestGrantTypeWireNames(t *testing.T) {
	known := []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.DeviceCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType, oauth2.PasswordGrantType, oauth2.TokenExchangeGrantType}
	for _, name := range append(slices.Clone(known), "Password", "urn:example:grant") {
		parsed, err := oauth2.ParseGrantType(string(name))
		if err != nil || parsed != name || parsed.IsExtension() == slices.Contains(known, name) {
			t.Fatalf("grant %q: %v", name, err)
		}
		wire, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		var back oauth2.GrantType
		if err := json.Unmarshal(wire, &back); err != nil || back != name {
			t.Fatalf("grant round trip: %s %v", wire, err)
		}
	}
	for _, bad := range []string{"", "bad name", "tab\t", "del\x7f", "café"} {
		if _, err := oauth2.ParseGrantType(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
		if _, err := json.Marshal(oauth2.GrantType(bad)); err == nil {
			t.Errorf("serialized %q", bad)
		}
	}
	for _, wire := range []string{`["authorization_code","bad name"]`, `[null]`, `[7]`} {
		var names []oauth2.GrantType
		if err := json.Unmarshal([]byte(wire), &names); err == nil {
			t.Errorf("accepted registration grant list %s", wire)
		}
	}
}

type grantRegistry struct {
	authRegistry
	names []oauth2.GrantType
}

func (r *grantRegistry) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	reg, err := r.authRegistry.LookupClient(ctx, id)
	if reg != nil {
		reg.GrantTypes = r.names
	}
	return reg, err
}

type extensionGrant struct {
	name  oauth2.GrantType
	calls int
}

func (g *extensionGrant) GrantType() oauth2.GrantType { return g.name }
func (g *extensionGrant) Exchange(context.Context, oauth2.ServerServices, *oauth2.AuthenticatedClient, oauth2.GrantRequest) (*oauth2.Token, error) {
	g.calls++
	// A recognizable refusal proves the request reached this exact grant.
	e, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "access_denied"})
	return nil, e
}

func TestGrantTypeDispatch(t *testing.T) {
	store, _, now := memoryFixture(t)
	g := &extensionGrant{name: "urn:example:grant"}
	reg := &grantRegistry{names: []oauth2.GrantType{g.name}}
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.test", Services: oauth2.ServerServices{Clients: reg, Tokens: store, Clock: now}, Extras: []oauth2.ServerGrant{g}}
	server, err := oauth2.NewAuthorizationServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		grant *string
		code  string
		calls int
	}{
		{nil, "invalid_request", 0}, {new(""), "unsupported_grant_type", 0}, {new("bad name"), "unsupported_grant_type", 0},
		{new("urn:example:Grant"), "unsupported_grant_type", 0}, {new(string(g.name)), "access_denied", 1},
	} {
		form := url.Values{}
		if tc.grant != nil {
			form.Set("grant_type", *tc.grant)
		}
		req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		req.SetBasicAuth("web", "secret")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		var reply struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || reply.Error != tc.code || g.calls != tc.calls {
			t.Fatalf("dispatch: got %q and %d calls, want %q and %d", reply.Error, g.calls, tc.code, tc.calls)
		}
	}

	reg.names = append(reg.names, "bad name")
	auth, err := oauth2.AuthenticateClient(t.Context(), reg, nil, url.Values{"client_id": {"web"}, "client_secret": {"secret"}})
	if auth != nil || err == nil || oauth2.ProtocolError(err).Code() != "server_error" {
		t.Fatal("malformed stored grant permitted authentication")
	}
	for _, bad := range []oauth2.GrantType{"", "bad name", oauth2.PasswordGrantType} {
		opts.Extras = []oauth2.ServerGrant{&extensionGrant{name: bad}}
		if _, err := oauth2.NewAuthorizationServer(opts); err == nil {
			t.Fatalf("registered invalid or reserved extra grant %q", bad)
		}
	}
}
