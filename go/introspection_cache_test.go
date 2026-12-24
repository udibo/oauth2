package oauth2_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type introspectionEndpoint struct {
	client *oauth2.DirectClient
	calls  atomic.Int64
	answer atomic.Value
	now    atomic.Int64
}

func newIntrospectionEndpoint(t *testing.T) *introspectionEndpoint {
	t.Helper()
	e := &introspectionEndpoint{}
	e.now.Store(1000)
	e.answer.Store(`{"active":true,"token_type":"Bearer","client_id":"app","exp":2000}`)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		e.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(e.answer.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		IntrospectionEndpoint: srv.URL + "/introspect", ClientID: "api", ClientSecret: oauth2.MustSecret("s"),
		Clock: func() time.Time { return time.Unix(e.now.Load(), 0) }, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.client = client
	return e
}

func (e *introspectionEndpoint) reader(ttl time.Duration) *oauth2.IntrospectionTokenReader {
	return &oauth2.IntrospectionTokenReader{Client: e.client, CacheTTL: ttl, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return registeredClient(id), nil },
	}}
}

func (e *introspectionEndpoint) expect(t *testing.T, r *oauth2.IntrospectionTokenReader, access string, active bool, calls int64) *oauth2.Token {
	t.Helper()
	token, err := r.GetToken(t.Context(), access)
	if err != nil || (token != nil) != active || e.calls.Load() != calls {
		t.Fatalf("token %v, error %v, %d calls; want active %v after %d", token, err, e.calls.Load(), active, calls)
	}
	return token
}

func TestIntrospectionIsNotCachedByDefault(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(0)
	e.expect(t, r, "a", true, 1)
	e.answer.Store(`{"active":false}`)
	e.expect(t, r, "a", false, 2)
}

func TestIntrospectionCacheReusesAnActiveAnswerUntilItsWindowEnds(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Minute)
	e.expect(t, r, "a", true, 1)
	e.answer.Store(`{"active":false}`)
	e.now.Add(59)
	e.expect(t, r, "a", true, 1)
	e.expect(t, r, "b", false, 2)
	e.now.Add(1)
	e.expect(t, r, "a", false, 3)
	e.expect(t, r, "a", false, 4)
}

func TestIntrospectionCacheWindowEndsWhenOnlyTheMonotonicClockAdvances(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Millisecond)
	e.expect(t, r, "a", true, 1)
	time.Sleep(5 * time.Millisecond)
	e.expect(t, r, "a", true, 2)
}

func TestIntrospectionCacheNeverOutlivesTheToken(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Minute)
	e.answer.Store(`{"active":true,"token_type":"Bearer","client_id":"app","exp":1010}`)
	e.expect(t, r, "a", true, 1)
	e.now.Store(1009)
	e.expect(t, r, "a", true, 1)
	e.now.Store(1010)
	e.expect(t, r, "a", false, 2)
	e.expect(t, r, "a", false, 3)
	e.answer.Store(`{"active":true,"token_type":"Bearer","client_id":"app","exp":"soon"}`)
	e.expect(t, r, "a", false, 4)
	e.expect(t, r, "a", false, 5)
	e.answer.Store(`{"active":true,"token_type":"Bearer","client_id":"app"}`)
	e.expect(t, r, "a", true, 6)
	e.expect(t, r, "a", true, 6)
}

func TestIntrospectionCacheChecksAndProjectsAReusedAnswerAgain(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Minute)
	first := e.expect(t, r, "a", true, 1)
	first.Claims["client_id"][1] = 'X'
	first.Claims["scope"] = json.RawMessage(`"admin"`)
	second := e.expect(t, r, "a", true, 1)
	if second.Client.ClientID() != "app" || second.Claims["scope"] != nil {
		t.Fatal("a caller changed the cached answer", second.Claims)
	}
	second.Claims["client_id"][1] = 'Y'
	if third := e.expect(t, r, "a", true, 1); third.Client.ClientID() != "app" {
		t.Fatal("a caller changed the cached answer through a reused one", third.Claims)
	}
	r.Issuer = "https://other.example"
	e.expect(t, r, "a", false, 1)
	r.Issuer = ""
	r.Lookup.Client = func(context.Context, string) (oauth2.Client, error) { return nil, nil }
	e.expect(t, r, "a", false, 1)
}

func TestIntrospectionCacheDropsTheOldestAnswerFirst(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Minute)
	r.CacheMaxEntries = 2
	for i, access := range []string{"a", "b", "c"} {
		e.expect(t, r, access, true, int64(i+1))
	}
	e.expect(t, r, "b", true, 3)
	e.expect(t, r, "c", true, 3)
	e.expect(t, r, "a", true, 4)
	e.expect(t, r, "b", true, 5)
}

func TestIntrospectionCacheServesConcurrentRequests(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	r := e.reader(time.Minute)
	r.CacheMaxEntries = 3
	var wait sync.WaitGroup
	for i := range 40 {
		wait.Go(func() {
			token, err := r.GetToken(t.Context(), fmt.Sprint(i%5))
			if err != nil || token == nil || token.AccessToken.Expose() != fmt.Sprint(i%5) {
				t.Error("concurrent request", token, err)
			}
		})
	}
	wait.Wait()
}

func TestIntrospectionCacheLimitsAreChecked(t *testing.T) {
	e := newIntrospectionEndpoint(t)
	for _, r := range []*oauth2.IntrospectionTokenReader{
		e.reader(-1), e.reader(oauth2.MaxIntrospectionCacheTTL + 1), {Client: e.client, CacheMaxEntries: -1, Lookup: e.reader(0).Lookup},
	} {
		if _, err := r.GetToken(t.Context(), "a"); err == nil {
			t.Error("accepted", r.CacheTTL, r.CacheMaxEntries)
		}
	}
	if e.calls.Load() != 0 {
		t.Fatal("called the endpoint")
	}
}
