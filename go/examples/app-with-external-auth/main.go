// Command app-with-external-auth is one process with a page, a
// backend-for-frontend (BFF) and a resource server that leaves sign-in to an
// external identity provider:
//
//   - /auth/login, /auth/callback, /auth/logout, /auth/session: the BFF.
//   - /api/me, /api/write, /api/admin: routes this process checks, each with
//     its own scope requirement, using the session's access token.
//   - /remote-api/...: forwarded to a separate API with the session's token.
//
// The browser holds only an HttpOnly session cookie, never a token.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

type user string

func (u user) UserID() string { return string(u) }

// config is read from the environment; every variable is optional.
type config struct {
	// Origin is this app's public origin. Plain HTTP is allowed only on a
	// literal loopback address, for development.
	Origin, Issuer, ClientID string
	ClientSecret             oauth2.Secret
	// RemoteAPI is where /remote-api/ forwards to; empty turns the proxy off.
	RemoteAPI string
}

func configFromEnv(lookup func(string) (string, bool)) (config, error) {
	read := func(name, fallback string) string {
		if v, ok := lookup(name); ok {
			return v
		}
		return fallback
	}
	c := config{
		Origin:    read("ORIGIN", "http://127.0.0.1:3000"),
		Issuer:    read("AUTH_SERVER_URL", "http://127.0.0.1:9000"),
		ClientID:  read("CLIENT_ID", "web-app"),
		RemoteAPI: read("REMOTE_API_URL", "http://127.0.0.1:8002/api"),
	}
	for name, value := range map[string]string{"ORIGIN": c.Origin, "AUTH_SERVER_URL": c.Issuer} {
		if u, err := url.Parse(value); err != nil || u.Host == "" {
			return config{}, fmt.Errorf("%s must be an absolute URL", name)
		}
	}
	secret, err := oauth2.NewSecret(read("CLIENT_SECRET", "web-app-secret"))
	if err != nil || secret.IsEmpty() {
		return config{}, errors.New("CLIENT_SECRET must be a non-empty secret")
	}
	c.ClientSecret = secret
	return c, nil
}

func loopbackHTTP(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// newApp wires the BFF, the protected routes and the proxy. httpClient
// reaches the identity provider and the remote API.
func newApp(c config, httpClient *http.Client) (http.Handler, error) {
	local := loopbackHTTP(c.Origin)
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
		HTTPClient: httpClient, Clock: time.Now, AllowLoopbackHTTP: local,
	})
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.NewScope("openid", "profile", "email", "offline_access", "read", "write", "admin")
	if err != nil {
		return nil, err
	}
	// Production with several instances needs a shared SessionStore.
	sessions, err := bff.NewMemorySessionStore(time.Now, 14*24*time.Hour)
	if err != nil {
		return nil, err
	}
	options := bff.Options{
		Client: client, Origin: c.Origin, Clock: time.Now, Sessions: sessions, Scope: scope,
		AllowLoopbackHTTP: local, InsecureLoopbackCookies: local,
	}
	if c.RemoteAPI != "" {
		options.ProxyBase = c.RemoteAPI
		options.Proxy = bff.ProxyOptions{MountPath: "/remote-api"}
	}
	browser, err := bff.New(options)
	if err != nil {
		return nil, err
	}
	reader := &oauth2.IntrospectionTokenReader{Client: client, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if id == client.ClientID() {
				return client, nil
			}
			return nil, nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) { return user(id), nil },
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(homePage))
	})
	mux.Handle("/auth/", browser)
	if c.RemoteAPI != "" {
		mux.Handle("/remote-api/", browser)
	}
	for path, permission := range map[string]string{"/api/me": "", "/api/write": "write", "/api/admin": "admin"} {
		var required oauth2.Scope
		if permission != "" {
			if required, err = oauth2.NewScope(permission); err != nil {
				return nil, err
			}
		}
		protected, err := browser.Protect(oauth2.ResourceServerOptions{
			Services: &oauth2.ResourceContext{Origin: c.Origin, Tokens: reader},
			Clock:    time.Now,
			Scope:    oauth2.ScopeRequirement{Required: required},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth2.RequestToken(r.Context())
			body := map[string]string{"route": path, "scope": token.Scope.String()}
			if token.User != nil {
				body["user"] = token.User.UserID()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
		}))
		if err != nil {
			return nil, err
		}
		mux.Handle("GET "+path, protected)
	}
	return mux, nil
}

// homePage calls each route with fetch. Every call sends the X-CSRF header
// the BFF requires on its protected and proxied routes.
const homePage = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>App with external auth</title>
<h1>App with external auth</h1>
<p id="who">Checking your session...</p>
<p><a href="/auth/login">Sign in</a></p>
<form method="post" action="/auth/logout"><button>Sign out</button></form>
<p>
  <button data-path="/api/me">GET /api/me</button>
  <button data-path="/api/write">GET /api/write</button>
  <button data-path="/api/admin">GET /api/admin</button>
  <button data-path="/remote-api/write">GET /remote-api/write</button>
</p>
<pre id="out"></pre>
<script>
  const call = (path) => fetch(path, { headers: { "X-CSRF": "1" } })
    .then(async (r) => r.status + " " + await r.text());
  call("/auth/session").then((text) => { document.getElementById("who").textContent = text; });
  for (const button of document.querySelectorAll("[data-path]")) {
    button.addEventListener("click", async () => {
      document.getElementById("out").textContent = await call(button.dataset.path);
    });
  }
</script>
</html>
`

func main() {
	c, err := configFromEnv(os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	app, err := newApp(c, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	u, _ := url.Parse(c.Origin)
	addr := u.Host
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	log.Printf("Listening on %s", c.Origin)
	server := &http.Server{Addr: addr, Handler: app, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}
