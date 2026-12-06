package devidp

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDrainActiveRequest(t *testing.T) {
	for _, finish := range []bool{true, false} {
		name := "deadline"
		if finish {
			name = "completion"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			started, draining, release := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
			defer close(release)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-release:
					io.WriteString(w, "completed")
				case <-r.Context().Done():
				}
			})}
			server.RegisterOnShutdown(func() { close(draining) })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			grace := 50 * time.Millisecond
			if finish {
				grace = 5 * time.Second
			}
			stopped := make(chan error, 1)
			go func() { stopped <- serve(ctx, server, ln, grace) }()
			reply := make(chan string, 1)
			go func() {
				client := &http.Client{Timeout: 10 * time.Second}
				resp, err := client.Get("http://" + ln.Addr().String())
				if err != nil {
					reply <- ""
					return
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				reply <- string(body)
			}()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("request never reached handler")
			}
			cancel()
			select {
			case <-draining:
			case <-time.After(10 * time.Second):
				t.Fatal("shutdown never began")
			}
			if finish {
				release <- struct{}{}
			}
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("server did not stop")
			}
			body := <-reply
			if (body == "completed") != finish {
				t.Fatalf("unexpected response %q", body)
			}
		})
	}
}

func TestAdminOptionDiagnostics(t *testing.T) {
	for _, tc := range []struct{ arg, want string }{
		{"--bogus", "unknown option --bogus"},
		{"--admin-tokn=private", "unknown option (not shown)"},
		{"--admin-token=", "at least 16 characters"},
		{"--admin-token=短短短短短短", "at least 16 characters"},
	} {
		err := Run(t.Context(), []string{tc.arg, "--port=0"}, io.Discard, io.Discard, time.Now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %q, got %v", tc.want, err)
		}
	}
}
