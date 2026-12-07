package oauth2_test

import (
	"bytes"
	"database/sql/driver"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestSecretNeverPrintsItsValue(t *testing.T) {
	s := oauth2.MustSecret("2YotnFZFEjr1zCsicMWpAA")
	holder := struct{ Token oauth2.Secret }{s}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		for _, v := range []any{s, &s, holder, &holder} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, "2Yotn") || strings.Contains(out, fmt.Sprintf("%x", "2Yotn")) {
				t.Errorf("%s printed %s", verb, out)
			}
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "token", s, "holder", holder)
	if strings.Contains(logs.String(), "2Yotn") {
		t.Fatal(logs.String())
	}
	out, err := json.Marshal(holder)
	if err != nil || string(out) != `{"Token":"[REDACTED]"}` {
		t.Fatal(string(out), err)
	}
	if s.Expose() != "2YotnFZFEjr1zCsicMWpAA" {
		t.Fatal("Expose")
	}
}

type secretTestHolder struct {
	Exported   oauth2.Secret
	unexported oauth2.Secret
	token      oauth2.Token
	nested     struct{ inner oauth2.Secret }
	list       []oauth2.Secret
	byName     map[string]oauth2.Secret
}

func TestSecretDoesNotPrintThroughUnexportedFields(t *testing.T) {
	const canary = "CANARY2YotnFZFEjr1zCsic"
	s := oauth2.MustSecret(canary)
	h := secretTestHolder{Exported: s, unexported: s, token: oauth2.Token{AccessToken: s}, list: []oauth2.Secret{s}, byName: map[string]oauth2.Secret{"k": s}}
	h.nested.inner = s
	leaks := func(out string) bool {
		return strings.Contains(out, canary) || strings.Contains(strings.ToLower(out), fmt.Sprintf("%x", canary))
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		for _, v := range []any{s, h, &h, struct{ app secretTestHolder }{h}} {
			if out := fmt.Sprintf(verb, v); leaks(out) {
				t.Errorf("%s printed %s", verb, out)
			}
		}
	}
	if err := fmt.Errorf("wrap: %+v", h); leaks(err.Error()) {
		t.Error(err)
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("x", "holder", h, "ptr", &h, "token", h.token)
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "holder", h, "token", h.token)
	if leaks(logs.String()) {
		t.Fatal(logs.String())
	}
}

func TestSecretRefusesDatabaseDriversAndBinaryEncoders(t *testing.T) {
	s := oauth2.MustSecret("abc")
	if v, err := s.Value(); v != nil || !errors.Is(err, oauth2.ErrSecretEncode) {
		t.Fatal(v, err)
	}
	if b, err := s.MarshalBinary(); b != nil || !errors.Is(err, oauth2.ErrSecretEncode) {
		t.Fatal(b, err)
	}
	if b, err := s.MarshalText(); b != nil || !errors.Is(err, oauth2.ErrSecretEncode) {
		t.Fatal(b, err)
	}
	if err := gob.NewEncoder(&bytes.Buffer{}).Encode(struct{ T oauth2.Secret }{s}); !errors.Is(err, oauth2.ErrSecretEncode) {
		t.Fatal("gob stored the placeholder", err)
	}
	if _, err := driver.DefaultParameterConverter.ConvertValue(s); err == nil {
		t.Fatal("database/sql converted a Secret")
	}
	var scanned oauth2.Secret
	for _, src := range []any{"abc", []byte("abc")} {
		if err := scanned.Scan(src); err != nil || scanned.Expose() != "abc" {
			t.Fatal(src, err)
		}
	}
	if err := scanned.Scan(nil); err != nil || !scanned.IsEmpty() {
		t.Fatal(err)
	}
	if err := scanned.Scan(oauth2.SecretPlaceholder); !errors.Is(err, oauth2.ErrSecretPlaceholder) {
		t.Fatal(err)
	}
	if err := scanned.Scan(42); err == nil {
		t.Fatal("scanned an int")
	}
}

func TestSecretRefusesThePlaceholder(t *testing.T) {
	if _, err := oauth2.NewSecret(oauth2.SecretPlaceholder); !errors.Is(err, oauth2.ErrSecretPlaceholder) {
		t.Fatal(err)
	}
	var holder struct{ Token oauth2.Secret }
	if err := json.Unmarshal([]byte(`{"Token":"[REDACTED]"}`), &holder); !errors.Is(err, oauth2.ErrSecretPlaceholder) {
		t.Fatal("a row saved without Expose read back", err)
	}
	if err := json.Unmarshal([]byte(`{"Token":"abc"}`), &holder); err != nil || holder.Token.Expose() != "abc" {
		t.Fatal(err)
	}
}

func TestSecretEquality(t *testing.T) {
	a := oauth2.MustSecret("a")
	if !a.Equal(oauth2.MustSecret("a")) || a.Equal(oauth2.MustSecret("b")) || a.Equal(oauth2.MustSecret("ab")) || !a.EqualString("a") || a.EqualString("") {
		t.Fatal("equality")
	}
	var zero oauth2.Secret
	if !zero.IsEmpty() || !oauth2.MustSecret("").IsEmpty() || zero.Equal(oauth2.MustSecret("")) || zero.EqualString("") || zero.Equal(zero) {
		t.Fatal("an empty secret must never match")
	}
}

func TestSecretsCannotBeComparedWithEqualsOrUsedAsMapKeys(t *testing.T) {
	if reflect.TypeFor[oauth2.Secret]().Comparable() {
		t.Fatal("== would compare a secret in variable time")
	}
}
