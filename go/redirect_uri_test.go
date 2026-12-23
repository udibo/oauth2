package oauth2_test

import (
	"errors"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestRedirectPatternValidation(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		rule    oauth2.RedirectPatternRule
	}{
		{"native:callback", ""},
		{"https://*.example.co.uk/cb", ""},
		{"https://pr-*-web.preview.example.org/cb", ""},
		{"https://*.www.ck/cb", ""},
		{"https://*.example.рф./cb", ""},
		{"myapp-*.example.org/cb", oauth2.RedirectPatternSyntax},
		{"https://*.example..org/cb", oauth2.RedirectPatternSyntax},
		{"https://*.example.org:67890/cb", oauth2.RedirectPatternSyntax},
		{"http://*.example.org/cb", oauth2.RedirectPatternScheme},
		{"https://*.example.org/*", oauth2.RedirectPatternWildcardCount},
		{"https://app.*.example.org/cb", oauth2.RedirectPatternPlacement},
		{"https://app.example.org/cb?to=*", oauth2.RedirectPatternPlacement},
		{"https://*@app.example.org/cb", oauth2.RedirectPatternPlacement},
		{"https://app.example.org/cb#*", oauth2.RedirectPatternPlacement},
		{"https://user@*.example.org/cb", oauth2.RedirectPatternSyntax},
		{"https://*.example.org/cb#frag", oauth2.RedirectPatternSyntax},
		{"https://*.github.io/cb", oauth2.RedirectPatternParentDomain},
		{"https://*.r.appspot.com/cb", oauth2.RedirectPatternParentDomain},
		{"https://*.рф/cb", oauth2.RedirectPatternParentDomain},
		{"https://xn--*.example.org/cb", oauth2.RedirectPatternSyntax},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			err := oauth2.CheckRedirectURIPattern(tc.pattern, oauth2.IsPublicSuffix)
			if err == nil {
				if tc.rule != "" {
					t.Fatal("unexpectedly accepted", tc.rule)
				}
				return
			}
			var violation *oauth2.RedirectPatternViolation
			if !errors.As(err, &violation) || violation.Rule != tc.rule {
				t.Fatalf("got %v, want %s", err, tc.rule)
			}
		})
	}
	if err := oauth2.CheckRedirectURIPattern("https://*.example.org/cb", nil); err == nil {
		t.Fatal("accepted wildcard without suffix predicate")
	}
	const registered = "https://preview-*.bücher.example.:443/cb"
	for _, tc := range []struct {
		requested string
		matches   bool
	}{
		{"https://preview-one.xn--bcher-kva.example/cb", true},
		{"https://preview-one.bücher.example:443/cb", true},
		{"https://preview-one.bücher.example./cb", false},
		{"https://preview-one.bücher.example:444/cb", false},
		{"https://preview-.bücher.example/cb", false},
	} {
		got, ok := oauth2.MatchRedirectURI([]string{registered}, tc.requested, oauth2.IsPublicSuffix)
		if ok != tc.matches || ok && got != registered {
			t.Errorf("match %s = %q, %v", tc.requested, got, ok)
		}
	}
}

func TestRedirectURINeverMatchesInvalidPunycode(t *testing.T) {
	registered := []string{"https://*.myorg.example.com/cb"}
	for _, host := range []string{"xn--zz", "xn--a", "XN--zz"} {
		if got, ok := oauth2.MatchRedirectURI(registered, "https://"+host+".myorg.example.com/cb", oauth2.IsPublicSuffix); ok {
			t.Errorf("%s matched %s", host, got)
		}
	}
	if _, ok := oauth2.MatchRedirectURI(registered, "https://xn--bcher-kva.myorg.example.com/cb", oauth2.IsPublicSuffix); !ok {
		t.Error("a valid punycode label did not match")
	}
}
