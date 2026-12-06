package devidp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

const Usage = "udibo-oauth2 idp dev [--config file] [--hostname host] [--port port] [--issuer URL] [--admin-token token] [--unsafe-remote-access]"

func Run(ctx context.Context, args []string, out, info io.Writer, clock oauth2.Clock) error {
	f := flag.NewFlagSet("idp dev", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	file := f.String("config", "", "JSON config")
	host := f.String("hostname", "", "listen address")
	port := f.Int("port", 0, "listen port")
	issuer := f.String("issuer", "", "public issuer")
	admin := f.String("admin-token", os.Getenv("IDP_ADMIN_TOKEN"), "admin credential")
	remote := f.Bool("unsafe-remote-access", false, "allow a non-loopback listener")
	for i, arg := range args {
		if arg == "--admin-token" && (i+1 == len(args) || strings.HasPrefix(args[i+1], "-")) {
			return errors.New("admin token value required")
		}
	}
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return errors.New(Usage)
	}
	c := defaults()
	if *file != "" {
		in, err := os.Open(*file)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(in, (1<<20)+1))
		closeErr := in.Close()
		if err != nil || closeErr != nil || len(raw) > 1<<20 {
			return errors.New("cannot read bounded provider config")
		}
		c, err = loadConfig(raw)
		if err != nil {
			return err
		}
	}
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "port":
			c.Port = *port
		case "hostname":
			c.Hostname = *host
		case "issuer":
			c.Issuer = *issuer
		}
	})
	if err := c.validate(); err != nil {
		return err
	}
	if !loopback(c.Hostname) && !*remote {
		return errors.New("non-loopback listeners require --unsafe-remote-access")
	}
	keys, err := c.keys(os.Getenv("OIDC_SIGNING_KEY"))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(strings.Trim(c.Hostname, "[]"), strconv.Itoa(c.Port)))
	if err != nil {
		return err
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	if !*remote && !addr.IP.IsLoopback() {
		return errors.New("listener must resolve to loopback")
	}
	h := c.Hostname
	if addr.IP.IsUnspecified() {
		h = "127.0.0.1"
	}
	local := "http://" + net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(addr.Port))
	if strings.EqualFold(h, "localhost") {
		local = "http://" + net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port))
	}
	if c.Issuer == "" {
		c.Issuer = local
	}
	if *admin == "" {
		*admin = oauth2.NewVerifier()
		fmt.Fprintln(info, "Generated admin token:", *admin)
	}
	p, err := newProvider(ctx, c, clock, keys, *admin)
	if err != nil {
		return err
	}
	var handler http.Handler = p
	if addr.IP.IsLoopback() {
		u, _ := url.Parse(c.Issuer)
		handler = loopbackHandler(p, u.Host, addr.IP.String(), strconv.Itoa(addr.Port))
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10}
	fmt.Fprintf(out, "Listening on %s\nIssuer: %s\n", local, c.Issuer)
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loopbackHandler(next http.Handler, issuerHost, bindHost, port string) http.Handler {
	hosts := map[string]bool{strings.ToLower(issuerHost): true}
	for _, host := range []string{"localhost", "127.0.0.1", "::1", bindHost} {
		hosts[net.JoinHostPort(host, port)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hosts[strings.ToLower(r.Host)] {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			problem(w, http.StatusMisdirectedRequest, "unexpected issuer host")
			return
		}
		next.ServeHTTP(w, r)
	})
}
