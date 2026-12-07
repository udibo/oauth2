package bff

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestSpecBFF(t *testing.T) {
	var spec struct {
		Defaults []struct {
			Name      string
			Value     any
			CheckedBy []string `yaml:"checked_by"`
		}
		Rules []struct {
			ID        string
			Rule      string
			CheckedBy []string `yaml:"checked_by"`
		}
	}
	testvectors.LoadSpec(t, "../../spec", "bff.yaml", &spec)

	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "rp", Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewMemorySessionStore(time.Now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Client: client, Origin: "https://app.example", Sessions: store, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	sameSite := map[http.SameSite]string{http.SameSiteLaxMode: "Lax", http.SameSiteStrictMode: "Strict", http.SameSiteNoneMode: "None"}
	got := map[string]any{
		"login_path":                   h.opts.Paths.Login,
		"callback_path":                h.opts.Paths.Callback,
		"session_path":                 h.opts.Paths.Session,
		"logout_path":                  h.opts.Paths.Logout,
		"backchannel_path":             h.opts.Paths.Backchannel,
		"session_cookie":               sessionCookie,
		"login_state_cookie":           pendingCookie,
		"session_cookie_same_site":     sameSite[h.opts.SessionCookieSameSite],
		"login_state_cookie_same_site": sameSite[http.SameSiteLaxMode],
		"csrf_enabled":                 h.opts.CSRF.Header != "",
		"csrf_header":                  http.CanonicalHeaderKey(h.opts.CSRF.Header),
		"rp_initiated_logout":          h.opts.RPInitiatedLogout,
		"backchannel_logout":           h.opts.BackchannelLogout != nil,
	}
	named := map[string]bool{}
	for _, d := range spec.Defaults {
		want := d.Value
		if s, ok := want.(string); ok && d.Name == "csrf_header" {
			want = http.CanonicalHeaderKey(s)
		}
		value, ok := got[d.Name]
		if !ok || value != want {
			t.Errorf("default %s = %v, spec says %v", d.Name, value, d.Value)
		}
		delete(got, d.Name)
		for _, id := range d.CheckedBy {
			named[id] = true
		}
	}
	for name := range got {
		t.Errorf("Go checks default %s that spec/bff.yaml does not list", name)
	}
	rules := map[string]bool{}
	for _, r := range spec.Rules {
		if rules[r.ID] || r.Rule == "" || len(r.CheckedBy) == 0 {
			t.Errorf("rule %q is repeated, empty or unchecked", r.ID)
		}
		rules[r.ID] = true
		for _, id := range r.CheckedBy {
			named[id] = true
		}
	}

	files, err := filepath.Glob("../../conformance/bff-scenarios/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatal("no BFF scenarios", err)
	}
	scenarios := map[string]bool{}
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct{ Scenarios []struct{ ID string } }
		if err := yaml.Unmarshal(body, &doc); err != nil {
			t.Fatal(file, err)
		}
		for _, s := range doc.Scenarios {
			scenarios[s.ID] = true
		}
	}
	for id := range named {
		if !scenarios[id] {
			t.Errorf("spec/bff.yaml names missing scenario %s", id)
		}
	}
	for id := range scenarios {
		if !named[id] {
			t.Errorf("scenario %s checks nothing spec/bff.yaml lists", id)
		}
	}
}
