package bff_test

import (
	"encoding/json"
	"github.com/udibo/oauth2/go"
	"reflect"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/internal/testvectors"
)

func fixture(t *testing.T, name string, dst any) {
	t.Helper()
	testvectors.Load(t, "../../conformance/vectors", name, dst)
}
func TestCookieHeaders(t *testing.T) {
	var file struct {
		Cases []struct {
			Name, Cookie string
			Key          string `json:"cookie_name"`
			Value        *string
		}
	}
	fixture(t, "bff-cookie-header", &file)
	for _, v := range file.Cases {
		t.Run(v.Name, func(t *testing.T) {
			got, ok := bff.CookieValue(v.Cookie, v.Key)
			if ok != (v.Value != nil) || ok && got != *v.Value {
				t.Fatalf("got %q, %t", got, ok)
			}
		})
	}
}
func TestProxyURL(t *testing.T) {
	var file struct {
		Cases []struct {
			Name, Base, URL, Error string
			Request                string `json:"request_url"`
			Prefix                 string `json:"strip_prefix"`
		}
	}
	fixture(t, "bff-proxy-url", &file)
	for _, v := range file.Cases {
		t.Run(v.Name, func(t *testing.T) {
			u, err := bff.ResolveProxyURL(v.Base, v.Request, v.Prefix)
			if v.Error != "" {
				if err == nil || err.Error() != v.Error {
					t.Fatalf("want refusal %q, got %v", v.Error, err)
				}
				return
			}
			if err != nil || u.String() != v.URL {
				t.Fatalf("want %s, got %v (%v)", v.URL, u, err)
			}
		})
	}
}
func TestSealedCookies(t *testing.T) {
	type wire struct {
		Secret           string
		Context          string `json:"key_context"`
		Now              int64  `json:"now_ms"`
		Session, Minimal bff.StoredSession
		Upgrade          json.RawMessage
		SealedUpgrade    map[string]string `json:"sealed_upgrade"`
		Pending          map[string]oauth2.StoredAuthRequestRecord
		Sealed           map[string]string
		SealedMinimal    map[string]string `json:"sealed_minimal"`
	}
	for _, name := range []string{"bff-session-cookie", "bff-auth-request-cookie"} {
		t.Run(name, func(t *testing.T) {
			var v wire
			fixture(t, name, &v)
			at := time.UnixMilli(v.Now)
			clock := func() time.Time { return at }
			keys, err := bff.NewCookieKeys([][]byte{[]byte(v.Secret)}, v.Context, clock)
			if err != nil {
				t.Fatal(err)
			}
			if v.Pending != nil {
				pending := map[string]bff.Pending{}
				for state, stored := range v.Pending {
					row, err := stored.Restore()
					if err != nil {
						t.Fatal(err)
					}
					pending[state] = row
				}
				for lang, raw := range v.Sealed {
					got, err := keys.OpenPending(raw)
					if err != nil || !reflect.DeepEqual(got, pending) {
						t.Fatal("cannot read", lang, err)
					}
				}
				raw, err := keys.SealPending(pending)
				if err != nil {
					t.Fatal(err)
				}
				at = at.Add(10 * time.Minute)
				got, err := keys.OpenPending(raw)
				if err != nil || len(got) != 0 {
					t.Fatal("kept expired pending states", err)
				}
				return
			}
			for _, g := range []struct {
				sealed map[string]string
				want   bff.StoredSession
			}{{v.Sealed, v.Session}, {v.SealedMinimal, v.Minimal}} {
				for lang, raw := range g.sealed {
					got, err := keys.OpenSession(raw, 24*time.Hour)
					if err != nil {
						t.Fatalf("cannot read %s: %v", lang, err)
					}
					wantJSON, _ := json.Marshal(g.want)
					gotJSON, _ := json.Marshal(got.Stored())
					if string(wantJSON) != string(gotJSON) {
						t.Fatalf("%s read %s, want %s", lang, gotJSON, wantJSON)
					}
				}
			}
			for source, cookie := range v.SealedUpgrade {
				session, err := keys.OpenSession(cookie, time.Hour)
				if err != nil {
					t.Fatal(source, err)
				}
				updated, err := keys.SealSession(*session)
				if err != nil {
					t.Fatal(source, err)
				}
				reopened, err := keys.OpenSession(updated, time.Hour)
				if err != nil {
					t.Fatal(source, err)
				}
				stored, err := json.Marshal(reopened.Stored())
				if err != nil {
					t.Fatal(err)
				}
				var got, want map[string]any
				if json.Unmarshal(stored, &got) != nil || json.Unmarshal(v.Upgrade, &want) != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("renewal changed the session from %s", source)
				}
			}
			session, err := v.Session.Restore()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := keys.SealSession(session)
			if err != nil {
				t.Fatal(err)
			}
			at = at.Add(time.Hour)
			if _, err = keys.OpenSession(raw, time.Hour); err == nil {
				t.Fatal("accepted at expiry")
			}
		})
	}
}

func TestStatefulSessionContracts(t *testing.T) {
	contracttest.BFFSessions(t, func(t *testing.T) (contracttest.BFFSessionStore, func(time.Duration)) {
		now := time.Unix(1000, 0)
		s, err := bff.NewMemorySessionStore(func() time.Time { return now }, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return s, func(d time.Duration) { now = now.Add(d) }
	})
}
