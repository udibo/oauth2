package oauth2_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestRequestLogger(t *testing.T) {
	u, err := url.Parse("https://user:password@app.example/cb?code=secret&code=next&x%20y=99&%21%27%28%29%2A=secret#fragment")
	if err != nil {
		t.Fatal(err)
	}
	if got := oauth2.RedactedRequestTarget(u); got != "/cb?code=[redacted]&code=[redacted]&x%20y=[redacted]&!'()*=[redacted]" {
		t.Fatal(got)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	var h http.Handler
	var delayed *http.Request
	h = oauth2.RequestLogger(log, clock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Fatal("lost flush interface")
		}
		if r.URL.Path == "/cb" {
			inner := httptest.NewRequest("GET", "/inner?token=sensitive", nil).WithContext(r.Context())
			h.ServeHTTP(httptest.NewRecorder(), inner)
			delayed = inner
		}
		now = now.Add(time.Millisecond)
		w.WriteHeader(204)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/cb?code=private", nil))
	h.ServeHTTP(httptest.NewRecorder(), delayed)
	d := json.NewDecoder(&buf)
	var first, second map[string]any
	if err := d.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(&second); err != nil {
		t.Fatal(err)
	}
	if first["target"] != "/cb?code=[redacted]" || first["status"] != float64(204) || first["elapsed"] != float64(2*time.Millisecond) || second["in_process"] != true {
		t.Fatal(first, second)
	}
	data, _ := json.Marshal(first["calls"])
	if strings.Contains(string(data), "sensitive") || !strings.Contains(string(data), "/inner?token=[redacted]") {
		t.Fatal(string(data))
	}
}
