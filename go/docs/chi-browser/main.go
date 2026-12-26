package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	oauth2 "github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

type user string

func (u user) UserID() string { return string(u) }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	const origin = "http://127.0.0.1:3100"
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: "http://127.0.0.1:9000", ClientID: "web-app", ClientSecret: oauth2.MustSecret("dev-secret"),
		Clock: time.Now, AllowLoopbackHTTP: true,
	})
	must(err)
	scope, err := oauth2.NewScope("openid", "profile", "orders:read")
	must(err)
	sessions, err := bff.NewMemorySessionStore(time.Now, time.Hour)
	must(err)
	browser, err := bff.New(bff.Options{
		Client: client, Origin: origin, Clock: time.Now, Sessions: sessions, Scope: scope,
		AllowLoopbackHTTP: true, InsecureLoopbackCookies: true,
	})
	must(err)
	reader := &oauth2.IntrospectionTokenReader{Client: client, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if id == client.ClientID() {
				return client, nil
			}
			return nil, nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) { return user(id), nil },
	}}
	required, err := oauth2.NewScope("orders:read")
	must(err)
	protected, err := browser.Protect(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		if token.User == nil {
			http.Error(w, "user required", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, token.User.UserID())
	}))
	must(err)
	mux := chi.NewRouter()
	mux.Mount("/auth", browser)
	mux.Handle("/api/orders", protected)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<form action="/auth/login" method="post"><button>Sign in</button></form>
<button id="orders">Orders</button> <button id="logout">Sign out</button>
<output></output>
<script>
  const headers = {"X-CSRF": "1"};
  document.querySelector("#orders").onclick = async () => {
    const r = await fetch("/api/orders", {headers});
    document.querySelector("output").textContent = r.status + " " + await r.text();
  };
  document.querySelector("#logout").onclick = async () => {
    const r = await fetch("/auth/logout", {method: "POST", headers});
    if (r.ok) location.replace("/");
  };
</script>
`)
	})
	must(http.ListenAndServe("127.0.0.1:3100", mux))
}
