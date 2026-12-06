package tenant_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestAccountMetadataAndLoginMethods(t *testing.T) {
	ctx := t.Context()
	const origin = "https://tenant.example"
	f, err := tenant.New(ctx, tenant.Options{Issuer: origin, Clock: func() time.Time { return time.Unix(1, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	flags := map[string]json.RawMessage{"seed": json.RawMessage(`"original"`)}
	must(f.AddUser(ctx, tenant.User{ID: "one", Username: "one", UserMetadata: flags, HasPassword: new(false)}))
	flags["seed"][1] = 'X'
	must(f.AddUser(ctx, tenant.User{ID: "two", Username: "two"}))
	must(f.AddClient(ctx, tenant.Client{ID: "app"}))
	token := func(id string) string {
		tok, e := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: id, ClientID: "app"})
		must(e)
		return tok
	}
	one, two := token("one"), token("two")
	client := f.HTTPClient()
	call := func(method, path, access, body string, status int) string {
		r, e := http.NewRequestWithContext(ctx, method, origin+"/api/account"+path, strings.NewReader(body))
		must(e)
		r.Header.Set("Authorization", "Bearer "+access)
		resp, e := client.Do(r)
		must(e)
		defer resp.Body.Close()
		data, e := io.ReadAll(resp.Body)
		must(e)
		if resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal(path, resp.StatusCode, string(data))
		}
		return string(data)
	}
	if !strings.Contains(call("GET", "", one, "", 200), "original") {
		t.Fatal("seeded metadata changed")
	}
	if !strings.Contains(call("PATCH", "", one, `{"userMetadata":{"seed":null,"new":{"value":true}}}`, 200), `"new"`) || strings.Contains(call("GET", "", two, "", 200), `"new"`) {
		t.Fatal("metadata isolation")
	}
	for _, raw := range []string{`{"userMetadata":[]}`, `{"userMetadata":{"x":"\u0000"}}`, `{"blocked":true}`, `{"userMetadata":{"nested":` + strings.Repeat("[", 8) + "true" + strings.Repeat("]", 8) + "}}", `{"userMetadata":{"large":"` + strings.Repeat("a", 16384) + `"}}`} {
		call("PATCH", "", one, raw, 400)
	}
	id, e := f.LinkAccount("one", tenant.LinkedAccount{Provider: "provider"})
	must(e)
	list := call("GET", "/linked-accounts", one, "", 200)
	if !strings.Contains(list, id) || !strings.Contains(list, `"hasPassword":false`) {
		t.Fatal(list)
	}
	call("DELETE", "/linked-accounts/"+id, two, "", 404)
	if !strings.Contains(call("DELETE", "/linked-accounts/"+id, one, "{}", 409), "last_method") {
		t.Fatal("missing last-method refusal")
	}
	_, e = f.LinkAccount("one", tenant.LinkedAccount{Provider: "other"})
	must(e)
	call("DELETE", "/linked-accounts/"+id, one, `{"unexpected":1}`, 400)
	call("DELETE", "/linked-accounts/"+id, one, "{}", 204)
	call("DELETE", "/linked-accounts/"+id, one, "", 404)
}
