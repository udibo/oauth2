package tenant_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestTenantBrowserBindings(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(1000, 0) }
	const origin = "https://tenant.example"
	const redirect = "https://rp.example/cb"
	f, e := tenant.New(ctx, tenant.Options{Issuer: origin, Clock: clock})
	if e != nil {
		t.Fatal(e)
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(f.AddUser(ctx, tenant.User{ID: "person", Username: "ada"}))
	must(f.AddUser(ctx, tenant.User{ID: "other", Username: "other"}))
	for _, org := range []string{"one", "two", "foreign"} {
		must(f.AddOrganization(tenant.Organization{ID: org, Slug: org + "-slug"}))
		if org != "foreign" {
			must(f.AddMember(org, "person", tenant.Membership{Permissions: []string{org + ".read"}}))
		}
	}
	must(f.SignInAs("person", tenant.SignIn{UserAgent: "test browser", IPAddress: "127.0.0.1"}))
	httpc := f.HTTPClient()
	client := func(id string, third bool) *oauth2.DirectClient {
		must(f.AddClient(ctx, tenant.Client{ID: id, Secret: "secret", RedirectURIs: []string{redirect}, ThirdParty: third, AccessTokenFormat: "jwt"}))
		c, e := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: origin, Clock: clock, HTTPClient: httpc, ClientID: id, ClientSecret: oauth2.MustSecret("secret"), TokenEndpointAuthMethod: oauth2.AuthClientSecretBasic})
		must(e)
		return c
	}
	own, third := client("app", false), client("integration", true)
	scope, e := oauth2.NewScope("openid", "profile", "offline_access")
	must(e)
	authorize := func(c *oauth2.DirectClient, org string, cookie *http.Cookie) (*oauth2.AuthorizationRequest, *http.Response) {
		p, e := c.AuthorizeWithParams(ctx, redirect, scope, map[string]string{"organization": org})
		must(e)
		r, e := http.NewRequestWithContext(ctx, "GET", p.URL, nil)
		must(e)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		resp, e := httpc.Do(r)
		must(e)
		resp.Body.Close()
		if resp.StatusCode != 302 {
			t.Fatal(resp.StatusCode)
		}
		return p, resp
	}
	redeem := func(c *oauth2.DirectClient, org string, cookie *http.Cookie) (*oauth2.ClientToken, *http.Cookie) {
		p, resp := authorize(c, org, cookie)
		if cookie == nil {
			if len(resp.Cookies()) != 1 || !resp.Cookies()[0].HttpOnly || !resp.Cookies()[0].Secure {
				t.Fatal(resp.Header)
			}
			cookie = resp.Cookies()[0]
		}
		tok, e := p.Callback(ctx, resp.Header.Get("Location"))
		must(e)
		if tok.RefreshToken.Expose() == "" || tok.IDToken.Expose() == "" {
			t.Fatal("missing credentials")
		}
		return tok, cookie
	}
	_, refused := authorize(own, "foreign", nil)
	loc, _ := url.Parse(refused.Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_request" || len(refused.Cookies()) != 0 {
		t.Fatal(loc)
	}
	a, cookie := redeem(own, "one-slug", nil)
	external, _ := redeem(third, "two", cookie)
	check := func(c *oauth2.DirectClient, tok *oauth2.ClientToken, org string, active bool) {
		doc, e := c.Introspect(ctx, tok.AccessToken.Expose())
		must(e)
		if (string(doc["active"]) == "true") != active || active && string(doc["org_id"]) != "\""+org+"\"" {
			t.Fatal(doc)
		}
	}
	check(own, a, "one", true)
	check(third, external, "two", true)
	b, _ := redeem(own, "two", cookie)
	check(own, a, "", false)
	if _, e = own.Refresh(ctx, a.RefreshToken.Expose()); e == nil {
		t.Fatal("obsolete first party refresh survived")
	}
	b, e = own.Refresh(ctx, b.RefreshToken.Expose())
	must(e)
	check(own, b, "two", true)
	call := func(method, path string, tok *oauth2.ClientToken, want int) map[string]json.RawMessage {
		r, e := http.NewRequestWithContext(ctx, method, origin+path, nil)
		must(e)
		r.Header.Set("Authorization", "Bearer "+tok.AccessToken.Expose())
		resp, e := httpc.Do(r)
		must(e)
		defer resp.Body.Close()
		doc := map[string]json.RawMessage{}
		if resp.StatusCode != 204 {
			must(json.NewDecoder(resp.Body).Decode(&doc))
		}
		if resp.StatusCode != want {
			t.Fatal(method, path, resp.StatusCode, doc)
		}
		return doc
	}
	const sessions = "/api/account/sessions"
	created, _ := redeem(own, "one", nil)
	doc := call("GET", sessions, b, 200)
	var rows []struct {
		ID        string
		Current   bool
		UserAgent string
	}
	must(json.Unmarshal(doc["sessions"], &rows))
	if len(rows) != 2 || !rows[0].Current || rows[1].Current || rows[0].UserAgent != "test browser" {
		t.Fatal(rows)
	}
	call("DELETE", sessions+"/"+rows[0].ID, b, 409)
	call("POST", sessions+"/revoke-others", b, 200)
	check(own, created, "", false)
	must(own.Revoke(ctx, b.RefreshToken.Expose(), string(oauth2.RefreshTokenHint)))
	check(own, b, "", false)
	check(third, external, "two", true)
	external, e = third.Refresh(ctx, external.RefreshToken.Expose())
	must(e)
	check(third, external, "two", true)
	isolated, e := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: "other", ClientID: "app"})
	must(e)
	doc = call("GET", sessions, &oauth2.ClientToken{AccessToken: oauth2.MustSecret(isolated)}, 200)
	if strings.TrimSpace(string(doc["sessions"])) != "[]" {
		t.Fatal(doc)
	}
}
