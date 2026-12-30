package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cacheTestClient string

func (c cacheTestClient) ClientID() string { return string(c) }

type cacheTestUser string

func (u cacheTestUser) UserID() string { return string(u) }

type remoteKeyFixture struct {
	t       *testing.T
	private map[string]*rsa.PrivateKey
	reader  *JWKSTokenReader
	fetches atomic.Int32
	offset  atomic.Int64

	mu        sync.Mutex
	answer    func(*http.Request) (int, string, error)
	requested []string
}

var remoteKeyPair = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	first, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	return []*rsa.PrivateKey{first, second}, err
})

// Runs in a synctest bubble, whose clock starts at midnight UTC 2000-01-01.
func newRemoteKeyFixture(t *testing.T, jwksURL string) *remoteKeyFixture {
	t.Helper()
	pair, err := remoteKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f := &remoteKeyFixture{t: t, private: map[string]*rsa.PrivateKey{"old": pair[0], "new": pair[1]}}
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.fetches.Add(1)
		f.mu.Lock()
		answer := f.answer
		f.requested = append(f.requested, r.URL.String())
		f.mu.Unlock()
		status, body, err := answer(r)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	f.reader, err = NewJWKSTokenReader(JWKSOptions{
		Issuer: "https://issuer.example", Audience: "api", JWKSURL: jwksURL, Algorithms: []string{"RS256", "PS256"},
		HTTPClient: &http.Client{Transport: transport},
		Clock:      func() time.Time { return time.Now().Add(time.Duration(f.offset.Load())) },
		Lookup: ModelLookup{
			Client: func(_ context.Context, id string) (Client, error) { return cacheTestClient(id), nil },
			User:   func(_ context.Context, id string) (User, error) { return cacheTestUser(id), nil },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *remoteKeyFixture) serve(answer func(*http.Request) (int, string, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

func (f *remoteKeyFixture) keySet(kids ...string) string {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, kid := range kids {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &f.private[kid].PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
	}
	body, err := json.Marshal(set)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(body)
}

func (f *remoteKeyFixture) publish(kids ...string) {
	body := f.keySet(kids...)
	f.serve(func(*http.Request) (int, string, error) { return 200, body, nil })
}

func (f *remoteKeyFixture) serveDiscovered(keyURL string, kids ...string) {
	body := f.keySet(kids...)
	f.serve(func(r *http.Request) (int, string, error) {
		switch r.URL.String() {
		case "https://issuer.example/.well-known/oauth-authorization-server":
			return 200, `{"issuer":"https://issuer.example","jwks_uri":"` + keyURL + `"}`, nil
		case keyURL:
			return 200, body, nil
		}
		return 404, "{}", nil
	})
}

func (f *remoteKeyFixture) wantNoRequestTo(target string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if slices.Contains(f.requested, target) {
		f.t.Fatalf("requested %s", target)
	}
}

func (f *remoteKeyFixture) fail() {
	f.serve(func(*http.Request) (int, string, error) { return 503, "{}", nil })
}

func (f *remoteKeyFixture) hang() {
	f.serve(func(r *http.Request) (int, string, error) {
		<-r.Context().Done()
		return 0, "", r.Context().Err()
	})
}

func (f *remoteKeyFixture) token(key, kid string) string {
	token, err := oauthcrypto.SignRS256(f.private[key], "at+jwt", kid, json.RawMessage(`{"iss":"https://issuer.example","aud":"api","sub":"u","client_id":"c","jti":"j","iat":946684800,"exp":4102444800}`))
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *remoteKeyFixture) check(token string) string {
	got, err := f.reader.GetToken(context.Background(), token)
	switch {
	case err != nil:
		var failure *Error
		if !errors.As(err, &failure) || failure.Code() != "temporarily_unavailable" {
			f.t.Errorf("error %v, want temporarily_unavailable", err)
		}
		return "unavailable"
	case got == nil:
		return "refused"
	}
	return "accepted"
}

func (f *remoteKeyFixture) want(token, want, when string) {
	f.t.Helper()
	if got := f.check(token); got != want {
		f.t.Errorf("%s: token %s, want %s", when, got, want)
	}
}

func (f *remoteKeyFixture) wantFetches(want int32, when string) {
	f.t.Helper()
	if got := f.fetches.Swap(0); got != want {
		f.t.Fatalf("%s: %d fetches, want %d", when, got, want)
	}
}

const testKeyURL = "https://issuer.example/keys"

func TestJWKSReaderReusesKeysForTenMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		token := f.token("old", "old")
		for range 21 {
			f.want(token, "accepted", "healthy issuer")
			time.Sleep(30 * time.Second)
		}
		f.wantFetches(1, "the first ten minutes")
		f.want(token, "accepted", "after ten minutes")
		f.wantFetches(1, "the refresh")
	})
}

func TestJWKSReaderKeepsVerifyingForADayWhileRefreshesFail(t *testing.T) {
	for name, down := range map[string]func(*remoteKeyFixture){"error status": (*remoteKeyFixture).fail, "no answer": (*remoteKeyFixture).hang} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newRemoteKeyFixture(t, testKeyURL)
				f.publish("old")
				token := f.token("old", "old")
				f.want(token, "accepted", "healthy issuer")
				start := time.Now()
				down(f)
				time.Sleep(11 * time.Minute)
				f.fetches.Store(0)
				outage := time.Now()
				for time.Since(outage) < 10*time.Minute {
					f.want(token, "accepted", "during the outage")
					time.Sleep(time.Second)
				}
				if got := f.fetches.Load(); got > 20 {
					t.Fatalf("%d fetches in ten minutes of failures, want at most one per 30 seconds", got)
				}
				time.Sleep(time.Until(start.Add(jwksMaxStale - 10*time.Second)))
				f.want(token, "accepted", "just within a day")
				time.Sleep(time.Until(start.Add(jwksMaxStale + time.Second)))
				f.want(token, "unavailable", "past a day")
				f.publish("old")
				time.Sleep(30 * time.Second)
				f.want(token, "accepted", "after the issuer recovers")
			})
		})
	}
}

func TestJWKSReaderMakesOneRequestWaitForARefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		token := f.token("old", "old")
		f.want(token, "accepted", "healthy issuer")
		time.Sleep(11 * time.Minute)
		body := f.keySet("old")
		f.serve(func(*http.Request) (int, string, error) {
			time.Sleep(2 * time.Second)
			return 200, body, nil
		})
		f.fetches.Store(0)
		var waited atomic.Int32
		var group sync.WaitGroup
		for range 50 {
			group.Go(func() {
				start := time.Now()
				f.want(token, "accepted", "during the refresh")
				if time.Since(start) > 0 {
					waited.Add(1)
				}
			})
		}
		group.Wait()
		if waited.Load() != 1 {
			t.Fatalf("%d of 50 requests waited, want 1", waited.Load())
		}
		f.wantFetches(1, "50 requests at once")
	})
}

func TestJWKSReaderSharesTheFirstFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		token := f.token("old", "old")
		var group sync.WaitGroup
		for range 50 {
			group.Go(func() { f.want(token, "accepted", "cold start") })
		}
		group.Wait()
		f.wantFetches(1, "50 requests at once")
	})
}

func TestJWKSReaderRefetchesForAKeyItDoesNotHold(t *testing.T) {
	for name, kid := range map[string]string{"unknown kid": "new", "no kid": ""} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newRemoteKeyFixture(t, testKeyURL)
				f.publish("old")
				rotated := f.token("new", kid)
				for range 100 {
					f.want(rotated, "refused", "before the rotation")
				}
				f.wantFetches(1, "a flood within 30 seconds")
				f.publish("old", "new")
				time.Sleep(30 * time.Second)
				f.want(rotated, "accepted", "after the rotation")
				f.want(f.token("old", "old"), "accepted", "the previous key")
				f.wantFetches(1, "the rotation")
			})
		})
	}
}

func TestJWKSReaderKeepsItsKeysWhenAnUnknownKidRefetchFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		known, unknown := f.token("old", "old"), f.token("new", "new")
		f.want(known, "accepted", "healthy issuer")
		f.hang()
		time.Sleep(time.Minute)
		var group sync.WaitGroup
		group.Go(func() { f.want(unknown, "refused", "unknown kid during an outage") })
		synctest.Wait()
		start := time.Now()
		f.want(known, "accepted", "during the refetch")
		if time.Since(start) != 0 {
			t.Fatal("a known kid waited for another token's refetch")
		}
		group.Wait()
		f.want(known, "accepted", "after the refetch failed")
	})
}

func TestJWKSReaderRefetchesWhenAKidMovesToAnotherAlgorithm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		published := f.keySet("old")
		body := strings.Replace(published, `"RS256"`, `"PS256"`, 1)
		f.serve(func(*http.Request) (int, string, error) { return 200, body, nil })
		token := f.token("old", "old")
		f.want(token, "refused", "a key for another algorithm")
		f.publish("old")
		time.Sleep(30 * time.Second)
		f.want(token, "accepted", "the key's new algorithm")
	})
}

func TestJWKSReaderDoesNotRefetchForABadSignatureUnderAKnownKid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		forged := f.token("new", "old")
		f.want(forged, "refused", "forged")
		time.Sleep(time.Minute)
		f.want(forged, "refused", "forged again")
		f.wantFetches(1, "forged signatures")
	})
}

func TestJWKSReaderStopsAcceptingAWithdrawnKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		old, rotated := f.token("old", "old"), f.token("new", "new")
		f.want(old, "accepted", "published")
		f.publish("new")
		time.Sleep(jwksMaxAge + time.Second)
		f.want(old, "refused", "the first request past ten minutes")

		f.publish("old")
		time.Sleep(jwksMaxAge + time.Second)
		f.want(old, "accepted", "published again")
		f.publish("new")
		time.Sleep(30 * time.Second)
		f.want(rotated, "accepted", "its replacement")
		f.want(old, "refused", "once a token names the replacement")
	})
}

func TestJWKSReaderDropsItsKeysWhenTheIssuerPublishesNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		token := f.token("old", "old")
		f.want(token, "accepted", "published")
		f.publish()
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "unavailable", "an empty key set")
		f.publish("old")
		f.wantFetches(2, "the empty set")
		time.Sleep(29 * time.Second)
		f.want(token, "unavailable", "within 30 seconds of the empty set")
		time.Sleep(time.Second)
		f.want(token, "accepted", "published again")
	})
}

func TestJWKSReaderFetchOutlivesTheRequestThatStartedIt(t *testing.T) {
	for name, held := range map[string]bool{"cold start": false, "refresh": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newRemoteKeyFixture(t, testKeyURL)
				f.publish("old")
				token, rotated := f.token("old", "old"), f.token("new", "new")
				if held {
					f.want(token, "accepted", "healthy issuer")
					time.Sleep(11 * time.Minute)
				}
				f.fetches.Store(0)
				body := f.keySet("old", "new")
				f.serve(func(r *http.Request) (int, string, error) {
					select {
					case <-time.After(2 * time.Second):
						return 200, body, nil
					case <-r.Context().Done():
						return 0, "", r.Context().Err()
					}
				})
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var group sync.WaitGroup
				group.Go(func() {
					if got, err := f.reader.GetToken(ctx, token); got != nil || !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("abandoned request returned %v, %v", got, err)
					}
				})
				synctest.Wait()
				group.Go(func() { f.want(rotated, "accepted", "a request that joined the fetch") })
				group.Wait()
				f.want(token, "accepted", "after the fetch")
				f.wantFetches(1, "an abandoned request")
			})
		})
	}
}

func TestJWKSReaderRetriesSoonerWhileItHoldsNoKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.fail()
		token := f.token("old", "old")
		start := time.Now()
		var at []time.Duration
		for time.Since(start) < 2*time.Minute {
			f.want(token, "unavailable", "no keys")
			if f.fetches.Swap(0) > 0 {
				at = append(at, time.Since(start))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(at) != 9 {
			t.Fatalf("fetches at %v, want 5 or fewer retries in 30 seconds, then one per 30 seconds", at)
		}
		for i, longest := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second} {
			gap := at[i+1] - at[i]
			if gap > longest+10*time.Millisecond || gap < longest*3/4 && at[i+1] < 30*time.Second {
				t.Fatalf("retry %d came %v after the last fetch, want up to a quarter less than %v", i+1, gap, longest)
			}
		}
		if at[5] > 30*time.Second+10*time.Millisecond || at[8]-at[7] < 30*time.Second {
			t.Fatalf("fetches at %v", at)
		}
		f.publish("old")
		time.Sleep(30 * time.Second)
		f.want(token, "accepted", "after recovery")
	})
}

func TestJWKSReaderRecoversWhenTheClockIsSetBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		token := f.token("old", "old")
		f.offset.Store(int64(48 * time.Hour))
		f.fail()
		f.want(token, "unavailable", "no keys")
		f.publish("old")
		f.offset.Store(0)
		f.want(token, "unavailable", "the first request after the correction")
		time.Sleep(30 * time.Second)
		f.want(token, "accepted", "30 seconds after the correction")

		f.offset.Store(int64(48 * time.Hour))
		f.want(token, "accepted", "ahead again")
		f.offset.Store(0)
		f.want(token, "accepted", "the correction with keys held")
		f.publish("new")
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "refused", "a withdrawn key ten minutes after the correction")
	})
}

func TestJWKSReaderDiscoversTheKeyEndpointAgainOnlyWhenItStopsServingKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, "")
		serving, body := "/first", f.keySet("old")
		var discoveries atomic.Int32
		handler := func(r *http.Request) (int, string, error) {
			switch r.URL.Path {
			case "/.well-known/oauth-authorization-server":
				discoveries.Add(1)
				return 200, `{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example` + serving + `"}`, nil
			case serving:
				return 200, body, nil
			}
			return 404, "{}", nil
		}
		f.serve(handler)
		token := f.token("old", "old")
		f.want(token, "accepted", "discovered")
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "accepted", "refreshed")
		f.hang()
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "accepted", "unreachable")
		f.serve(handler)
		time.Sleep(time.Minute)
		f.want(token, "accepted", "reachable again")
		if discoveries.Load() != 1 {
			t.Fatalf("%d discoveries, want 1", discoveries.Load())
		}
		f.serve(func(r *http.Request) (int, string, error) { return 404, "{}", nil })
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "accepted", "the endpoint is gone")
		serving, body = "/second", f.keySet("new")
		f.serve(handler)
		time.Sleep(30 * time.Second)
		f.want(f.token("new", "new"), "accepted", "the endpoint moved")
		f.want(token, "refused", "a key the new endpoint does not publish")
	})
}

func TestJWKSReaderReturnsToAKnownKeyEndpointWhileDiscoveryIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, "")
		f.serveDiscovered(testKeyURL, "old")
		token := f.token("old", "old")
		f.want(token, "accepted", "discovered")
		f.fail()
		time.Sleep(jwksMaxAge + time.Second)
		f.want(token, "accepted", "one failed refresh")

		withdrawn := f.keySet("new")
		f.serve(func(r *http.Request) (int, string, error) {
			if r.URL.String() == testKeyURL {
				return 200, withdrawn, nil
			}
			return 503, "{}", nil
		})
		time.Sleep(30 * time.Second)
		f.want(token, "refused", "a withdrawn key once the endpoint recovers")
	})
}

func TestJWKSReaderNeverRequestsAnUnsafeDiscoveredKeyEndpoint(t *testing.T) {
	for _, target := range []string{"http://issuer.example/keys", "http://169.254.169.254/keys", "https://user@issuer.example/keys", "file:///keys"} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newRemoteKeyFixture(t, "")
				token := f.token("old", "old")
				f.serveDiscovered(target, "old")
				f.want(token, "unavailable", "first discovery")
				f.wantNoRequestTo(target)

				f = newRemoteKeyFixture(t, "")
				f.serveDiscovered(testKeyURL, "old")
				f.want(token, "accepted", "a safe endpoint")
				f.serveDiscovered(target, "new")
				time.Sleep(jwksMaxAge + time.Second)
				f.want(token, "accepted", "an unsafe rediscovery")
				f.wantNoRequestTo(target)
			})
		})
	}
}

func TestJWKSReaderKeepsTheFetchLimitWhenTheClockStepsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRemoteKeyFixture(t, testKeyURL)
		f.publish("old")
		unknown := f.token("new", "new")
		f.want(unknown, "refused", "unknown kid")
		for step := range 10 {
			f.offset.Store(-int64(time.Duration(step+1) * 100 * time.Millisecond))
			f.want(unknown, "refused", "after a step back")
		}
		f.wantFetches(1, "ten small steps back")
	})
}
