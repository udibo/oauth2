package main

import (
	"bufio"
	"context"
	"fmt"
	o "github.com/udibo/oauth2/go"
	"os"
	"strings"
	"time"
)

var in = bufio.NewReader(os.Stdin)

func ask(u string) string {
	fmt.Println(u)
	s, e := in.ReadString('\n')
	must(e)
	return strings.TrimSpace(s)
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func check(ok bool, s string) {
	if !ok {
		panic(s)
	}
	fmt.Fprintln(os.Stderr, s)
}

type id string

func (i id) ClientID() string { return string(i) }
func (i id) UserID() string   { return string(i) }
func main() {
	n := os.Args[1]
	ctx := context.Background()
	secret, e := o.NewSecret("lab-secret")
	must(e)
	opts := o.DirectClientOptions{Issuer: os.Args[2], ClientID: "lab", ClientSecret: secret, Clock: time.Now, AllowLoopbackHTTP: true}
	if n == "hydra" {
		opts.IntrospectionEndpoint = "http://127.0.0.1:4445/admin/oauth2/introspect"
	}
	c, e := o.NewDirectClient(opts)
	must(e)
	_, e = c.Discover(ctx)
	must(e)
	s, e := o.ParseScope(os.Args[3])
	must(e)
	params := map[string]string{}
	if n == "op" {
		params["prompt"] = "consent"
	}
	login := func() *o.ClientToken {
		a, e := c.AuthorizeWithParams(ctx, "http://127.0.0.1:9100/cb", s, params)
		must(e)
		t, e := a.Callback(ctx, ask(a.URL))
		must(e)
		claims, e := c.VerifyIDToken(ctx, t, "")
		must(e)
		u, e := c.UserInfo(ctx, t, "")
		must(e)
		check(string(claims["sub"]) == string(u["sub"]), "login userinfo OK")
		return t
	}
	t := login()
	kid := strings.Split(t.IDToken.Expose(), ".")[0]
	for range 2 {
		before := t.RefreshToken.Expose()
		t, e = c.Refresh(ctx, before)
		must(e)
		check(t.RefreshToken.Expose() != "" && t.RefreshToken.Expose() != before, "refresh OK")
	}
	reader := o.IntrospectionTokenReader{Client: c, Lookup: o.ModelLookup{Client: func(_ context.Context, v string) (o.Client, error) { return id(v), nil }, User: func(_ context.Context, v string) (o.User, error) { return id(v), nil }}}
	valid, e := reader.GetToken(ctx, t.AccessToken.Expose())
	must(e)
	bad, e := reader.GetToken(ctx, "invalid")
	must(e)
	check(valid != nil && bad == nil, "api OK")
	check(ask("api "+n+" "+t.AccessToken.Expose()) == "ok", "HTTP OK")
	url, e := c.EndSessionURL(ctx, "http://127.0.0.1:9100/done", t.IDToken.Expose())
	must(e)
	if os.Args[4] == "switch" {
		must(c.Revoke(ctx, t.RefreshToken.Expose(), "refresh_token"))
		t = nil
	}
	check(strings.HasSuffix(ask(url), "/done"), "logout OK")
	if os.Args[4] == "switch" {
		return
	}
	ask("rotate " + n)
	check(kid != strings.Split(login().IDToken.Expose(), ".")[0], "keys OK")
}
