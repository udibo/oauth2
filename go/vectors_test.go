package oauth2_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/testvectors"
	"go.yaml.in/yaml/v3"
)

func fixture(t *testing.T, name string, dst any) {
	t.Helper()
	testvectors.Load(t, "../conformance/vectors", name, dst)
}

func TestErrorResponses(t *testing.T) {
	type format struct {
		ContentType string `json:"content_type"`
		Body        map[string]any
	}
	var v struct {
		Cases []struct {
			Name, Code, Message string
			Status              int
			URI                 string `json:"error_uri"`
			Extensions          map[string]json.RawMessage
			OAuth               format `json:"oauth2"`
			Problem             format `json:"problem_details"`
		}
	}
	fixture(t, "error-responses", &v)
	for _, r := range v.Cases {
		t.Run(r.Name, func(t *testing.T) {
			cookies := []string{"first=1; Path=/", "second=2; Path=/"}
			e, err := oauth2.NewError(oauth2.ErrorOptions{Code: r.Code, Message: r.Message, URI: r.URI, Extensions: r.Extensions, Headers: http.Header{"Set-Cookie": cookies, "Content-Type": {"text/plain"}}})
			if err != nil {
				t.Fatal(err)
			}
			for f, want := range map[oauth2.ErrorFormat]format{oauth2.OAuthFormat: r.OAuth, oauth2.ProblemDetailsFormat: r.Problem} {
				w := httptest.NewRecorder()
				if err := e.Write(w, f); err != nil {
					t.Fatal(err)
				}
				resp := w.Result()
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				var got map[string]any
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != r.Status || resp.Header.Get("Content-Type") != want.ContentType || !reflect.DeepEqual(got, want.Body) || !reflect.DeepEqual(resp.Header.Values("Set-Cookie"), cookies) {
					t.Fatalf("format %v: %d %v %s", f, resp.StatusCode, resp.Header, body)
				}
			}
		})
	}
}

func TestEncoding(t *testing.T) {
	var basic struct {
		Parse []struct {
			Name, Header string
			Credentials  *struct{ Name, Pass string }
		}
		Encode []struct {
			ID     string `json:"client_id"`
			Secret string `json:"client_secret"`
			Header string
		}
	}
	fixture(t, "basic-auth", &basic)
	for _, v := range basic.Parse {
		id, secret, ok := oauth2.ParseBasicAuth(v.Header)
		if ok != (v.Credentials != nil) || ok && (id != v.Credentials.Name || secret != v.Credentials.Pass) {
			t.Errorf("unexpected credentials for %s", v.Name)
		}
	}
	for _, v := range basic.Encode {
		if oauth2.BasicAuth(v.ID, v.Secret) != v.Header {
			t.Errorf("wrong header for %q", v.ID)
		}
	}
	var pkce struct {
		Challenges []struct{ Name, Verifier, Method, Challenge string }
		Verifiers  []struct {
			Name, Verifier string
			Valid          bool
		}
	}
	fixture(t, "pkce", &pkce)
	for _, v := range pkce.Challenges {
		if v.Method != "S256" || oauth2.S256Challenge(v.Verifier) != v.Challenge || !oauth2.VerifyCodeChallenge(v.Verifier, v.Challenge, v.Method) {
			t.Error(v.Name)
		}
	}
	for _, v := range pkce.Verifiers {
		if oauth2.ValidVerifier(v.Verifier) != v.Valid {
			t.Error(v.Name)
		}
	}
	var scope struct {
		Cases []struct {
			Name, Input string
			Tokens      []string
		}
	}
	fixture(t, "scope", &scope)
	for _, v := range scope.Cases {
		got, err := oauth2.ParseScope(v.Input)
		if (err != nil) != (v.Tokens == nil) || !reflect.DeepEqual(got.Tokens(), v.Tokens) {
			t.Error(v.Name)
		}
	}
}

func TestExpirySpec(t *testing.T) {
	var spec struct {
		Cases []struct {
			Kind              string
			Exp               yaml.Node
			Now               int64 `yaml:"now_ms"`
			ExpiresAt         int64 `yaml:"expires_at_ms"`
			Skew              int   `yaml:"skew_seconds"`
			Required, Expired bool
		}
	}
	body, err := readSpecFile(t, "expiry.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = yaml.Unmarshal(body, &spec); err != nil {
		t.Fatal(err)
	}
	for _, v := range spec.Cases {
		now := time.UnixMilli(v.Now)
		skew := time.Duration(v.Skew) * time.Second
		var got bool
		switch v.Kind {
		case "jwt":
			var raw json.RawMessage
			if v.Exp.Kind != 0 {
				var value any
				if err := v.Exp.Decode(&value); err != nil {
					t.Fatal(err)
				}
				raw, err = json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
			}
			got = oauth2.JWTExpired(now, raw, skew, v.Required)
		case "stored":
			expires := time.UnixMilli(v.ExpiresAt)
			got = oauth2.StoredExpired(now, &expires, skew)
		default:
			t.Fatalf("unknown expiry case %q", v.Kind)
		}
		if got != v.Expired {
			t.Errorf("%s now=%d exp=%v got expired=%v", v.Kind, v.Now, v.Exp.Value, got)
		}
	}
}

func TestResourceIndicatorVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name, Value string
			Valid       bool
		}
	}
	fixture(t, "resource-indicator", &vectors)
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := oauth2.ResourceIndicator(url.Values{"resource": {tc.Value}})
			if (err == nil) != tc.Valid || tc.Valid && got != tc.Value || err != nil && oauth2.ProtocolError(err).Code() != "invalid_target" {
				t.Fatalf("value %q produced %q, %v", tc.Value, got, err)
			}
		})
	}
	if _, err := oauth2.ResourceIndicator(url.Values{"resource": {"urn:test", "urn:test"}}); err == nil {
		t.Fatal("accepted repeated resource")
	}
}

func TestRedirectURI(t *testing.T) {
	var v struct {
		Cases []struct {
			Name       string
			Registered []string
			URI        string `json:"redirect_uri"`
			UsePSL     bool   `json:"public_suffix_list"`
			Match      *string
		}
	}
	fixture(t, "redirect-uri", &v)
	for _, row := range v.Cases {
		t.Run(row.Name, func(t *testing.T) {
			var list func(string) bool
			if row.UsePSL {
				list = oauth2.IsPublicSuffix
			}
			match, ok := oauth2.MatchRedirectURI(row.Registered, row.URI, list)
			if ok != (row.Match != nil) || ok && match != *row.Match {
				t.Fatalf("got %q, %v", match, ok)
			}
		})
	}
	for _, uri := range []string{"https://a.foo.ck/cb", "https://name@a.example.org/cb", "https://a.example.org/cb#fragment", "https://bad..example.org/cb", "https://XN--zz.example.org/cb"} {
		if _, ok := oauth2.MatchRedirectURI([]string{"https://*.ck/cb", "https://*.example.org/cb"}, uri, oauth2.IsPublicSuffix); ok {
			t.Errorf("accepted %s", uri)
		}
	}
	if _, ok := oauth2.MatchRedirectURI([]string{"https://*.ck/cb"}, "https://foo.ck/cb", func(s string) bool { return s == "udibo-public-suffix-probe.ck" }); ok {
		t.Error("accepted wildcard over a public suffix rule")
	}
}

func TestGrantTypeVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name, Value  string
			Valid, Known bool
		}
	}
	fixture(t, "grant-type", &vectors)
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := oauth2.ParseGrantType(tc.Value)
			if (err == nil) != tc.Valid {
				t.Fatalf("value %q: err %v, want valid=%v", tc.Value, err, tc.Valid)
			}
			if err == nil && (string(got) != tc.Value || got.IsExtension() == tc.Known) {
				t.Fatalf("value %q parsed to %q, extension=%v, want known=%v", tc.Value, got, got.IsExtension(), tc.Known)
			}
		})
	}
}

func readSpecFile(t *testing.T, name string) ([]byte, error) {
	t.Helper()
	body, err := os.ReadFile("../spec/" + name)
	if err == nil {
		t.Logf("[spec:%s]", name)
	}
	return body, err
}

func loadSpec(t *testing.T, name string, dst any) {
	t.Helper()
	testvectors.LoadSpec(t, "../spec", name, dst)
}
