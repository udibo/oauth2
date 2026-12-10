package tenant_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestOrganizationListingPagesBothWaysAndValidatesWrites(t *testing.T) {
	ctx := t.Context()
	const issuer = "https://tenant.example"
	f, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: func() time.Time { return time.Unix(1000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddUser(ctx, tenant.User{ID: "user", Username: "ada"}); err != nil {
		t.Fatal(err)
	}
	if err := f.AddClient(ctx, tenant.Client{ID: "app"}); err != nil {
		t.Fatal(err)
	}
	for i := range 25 {
		id := fmt.Sprintf("org-%02d", i)
		if err := f.AddOrganization(tenant.Organization{ID: id, Slug: "slug-" + id}); err != nil {
			t.Fatal(err)
		}
		if err := f.AddMember(id, "user", tenant.Membership{Roles: []string{"owner"}}); err != nil {
			t.Fatal(err)
		}
	}
	token, err := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: "user", ClientID: "app"})
	if err != nil {
		t.Fatal(err)
	}
	client := f.HTTPClient()
	send := func(method, path, body string) (int, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, issuer+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var raw json.RawMessage
		_ = json.NewDecoder(res.Body).Decode(&raw)
		return res.StatusCode, raw
	}
	type page struct {
		Data    []struct{ ID string }
		Cursors struct{ Next, Prev *string }
		HasMore bool
	}
	list := func(query url.Values) page {
		t.Helper()
		status, raw := send("GET", "/api/organizations?"+query.Encode(), "")
		var p page
		if status != 200 || json.Unmarshal(raw, &p) != nil {
			t.Fatal(status, string(raw))
		}
		return p
	}
	first := list(url.Values{"limit": {"10"}})
	if len(first.Data) != 10 || !first.HasMore || first.Cursors.Prev != nil || first.Cursors.Next == nil {
		t.Fatal("first page", first)
	}
	second := list(url.Values{"limit": {"10"}, "cursor": {*first.Cursors.Next}})
	if len(second.Data) != 10 || second.Cursors.Prev == nil || second.Data[0].ID <= first.Data[9].ID {
		t.Fatal("second page", second)
	}
	back := list(url.Values{"limit": {"10"}, "cursor": {*second.Cursors.Prev}})
	if len(back.Data) != 10 || back.Data[0].ID != first.Data[0].ID || back.HasMore {
		t.Fatal("previous page did not return to the start", back)
	}
	if p := list(url.Values{"limit": {"0"}}); len(p.Data) != 1 {
		t.Fatal("limit below one not raised to one", len(p.Data))
	}
	if p := list(url.Values{"limit": {"500"}}); len(p.Data) != 25 || p.HasMore {
		t.Fatal("limit above the cap", len(p.Data))
	}

	for name, body := range map[string]string{
		"not an object":       `[]`,
		"empty name":          `{"name":""}`,
		"name too long":       `{"name":"` + strings.Repeat("n", 101) + `"}`,
		"control character":   `{"name":"bad\u0007name"}`,
		"metadata not object": `{"name":"Fine","metadata":"text"}`,
	} {
		if status, raw := send("POST", "/api/organizations", body); status != 400 && status != 422 {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	for name, body := range map[string]string{
		"not an object":           `"invite"`,
		"bad email":               `{"email":"not-an-email","role":"member"}`,
		"bad role":                `{"email":"bea@example.com","role":"Member Role"}`,
		"empty return_to":         `{"email":"bea@example.com","role":"member","return_to":""}`,
		"return_to with control":  `{"email":"bea@example.com","role":"member","return_to":"/x\u0000"}`,
		"return_to too long":      `{"email":"bea@example.com","role":"member","return_to":"/` + strings.Repeat("a", 2048) + `"}`,
		"return_to foreign host":  `{"email":"bea@example.com","role":"member","return_to":"https://evil.example/"}`,
		"return_to with userinfo": `{"email":"bea@example.com","role":"member","return_to":"https://user@app.example/"}`,
		"return_to javascript":    `{"email":"bea@example.com","role":"member","return_to":"javascript:alert(1)"}`,
	} {
		if status, raw := send("POST", "/api/organizations/org-00/invitations", body); status != 400 && status != 422 {
			t.Errorf("invitation %s: %d %s", name, status, raw)
		}
	}
	if status, _ := send("GET", "/api/organizations/org-00/invitations?status=accepted", ""); status != 400 && status != 422 {
		t.Fatal("unknown invitation status filter", status)
	}
	if status, _ := send("GET", "/api/organizations/org-00/invitations?status=outstanding", ""); status != 200 {
		t.Fatal("outstanding invitation filter", status)
	}
	if status, _ := send("PUT", "/api/organizations", `{}`); status != 405 {
		t.Fatal("PUT on the collection", status)
	}
	if status, _ := send("GET", "/api/organizations/org-00/unknown", ""); status != 404 {
		t.Fatal("unknown organization path", status)
	}
}
