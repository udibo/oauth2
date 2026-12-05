// Command conformance-server runs the seedable Go server for the shared suite.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/udibo/oauth2/go/internal/bffharness"
	"github.com/udibo/oauth2/go/internal/clientharness"
	"github.com/udibo/oauth2/go/internal/serverharness"
)

func main() {
	exitWithStdin := flag.Bool("exit-with-stdin", false, "exit when the parent closes stdin")
	client := flag.Bool("client", false, "serve the direct client control protocol")
	bffMode := flag.Bool("bff", false, "serve the browser BFF control protocol")
	port := flag.Int("port", 0, "loopback listen port")
	flag.Parse()
	if *client && *bffMode {
		log.Fatal("choose one harness role")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		log.Fatal(err)
	}
	origin := "http://" + ln.Addr().String()
	var app http.Handler = &serverharness.Handler{Origin: origin}
	if *client {
		app = clientharness.New()
	} else if *bffMode {
		app = bffharness.New(origin)
	}
	server := &http.Server{Handler: app, ReadHeaderTimeout: 5 * time.Second}
	if *exitWithStdin {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); _ = server.Close() }()
	}
	fmt.Println("Listening on", origin)
	if err = server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
