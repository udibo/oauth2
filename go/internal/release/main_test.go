package main

import (
	"testing"
	"time"
)

func TestOnlyShippedGoFilesCanRelease(t *testing.T) {
	for file, want := range map[string]bool{
		"go/scope.go":                         true,
		"go/go.mod":                           true,
		"go/go.sum":                           true,
		"go/README.md":                        true,
		"go/docs/quickstart.md":               true,
		"go/identity/passkey/service.go":      true,
		"go/oauthtest/server.go":              true,
		"go/internal/devidp/provider.go":      true,
		"go/scope_test.go":                    false,
		"go/interop/bff_test.go":              false,
		"go/internal/serverharness/h.go":      false,
		"go/internal/contractcoverage/x.go":   false,
		"go/cmd/conformance-server/main.go":   false,
		"go/examples/api-service/main.go":     false,
		"go/PORTING.md":                       false,
		"go/AGENTS.md":                        false,
		"go/identity/testdata/fixture.json":   false,
		"rust/crates/udibo-oauth2/src/lib.rs": false,
		"typescript/src/index.ts":             false,
		"conformance/vectors/jws.json":        false,
	} {
		if shipped(file) != want {
			t.Errorf("shipped(%s) = %v", file, !want)
		}
	}
}

func TestCommitTypesChooseTheBump(t *testing.T) {
	code := []string{"go/scope.go"}
	tests := []string{"go/scope_test.go"}
	for _, tc := range []struct {
		name    string
		last    version
		commits []commit
		want    string
	}{
		{"nothing", version{0, 1, 0}, nil, ""},
		{"test-only fix", version{0, 1, 0}, []commit{{"a", "fix(go): x", tests}}, ""},
		{"docs and chore", version{0, 1, 0}, []commit{{"a", "docs(go): x", code}, {"b", "chore: y", code}}, ""},
		{"fix", version{0, 1, 0}, []commit{{"a", "fix(go): x", code}}, "go/v0.1.1"},
		{"deps", version{0, 1, 0}, []commit{{"a", "chore(deps): bump", []string{"go/go.sum"}}}, "go/v0.1.1"},
		{"feat", version{0, 1, 3}, []commit{{"a", "fix: x", code}, {"b", "feat(go): y", code}}, "go/v0.2.0"},
		{"breaking scoped bang", version{0, 28, 0}, []commit{{"a", "fix: x", code}, {"b", "feat(go)!: y", code}}, "go/v1.0.0"},
		{"breaking test only", version{0, 28, 0}, []commit{{"a", "feat!: y", tests}}, ""},
		{"breaking footer before 1.0", version{0, 1, 3}, []commit{{"a", "fix: y\n\nBREAKING CHANGE: z", code}}, "go/v1.0.0"},
		{"breaking after 1.0", version{1, 2, 3}, []commit{{"a", "refactor!: y", code}}, "go/v2.0.0"},
		{"other language's feat", version{0, 1, 0}, []commit{{"a", "feat: y", []string{"typescript/src/a.ts"}}}, ""},
	} {
		p := next(tc.last, tc.commits)
		got := ""
		if p != nil {
			got = p.Tag
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestNotesListReleasedCommitsBySection(t *testing.T) {
	p := next(version{0, 1, 0}, []commit{
		{"1111111111", "fix(go): close the gap", []string{"go/a.go"}},
		{"2222222222", "feat(go)!: rename", []string{"go/b.go"}},
		{"3333333333", "test(go): more", []string{"go/a_test.go"}},
	})
	want := "### Breaking changes\n\n- rename (22222222)\n\n### Bug fixes\n\n- close the gap (11111111)\n"
	if p == nil || p.Notes != want {
		t.Fatalf("notes %q", p)
	}
}

func TestChangelogPutsTheNewReleaseFirst(t *testing.T) {
	date := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	first := withEntry("", &plan{Tag: "go/v0.4.3", Notes: "### Bug fixes\n\n- a (11111111)\n"}, date)
	want := "# Changelog\n\n## [v0.4.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.3) (2026-12-08)\n\n### Bug fixes\n\n- a (11111111)\n"
	if first != want {
		t.Fatalf("first entry %q", first)
	}
	second := withEntry(first, &plan{Tag: "go/v0.5.0", Notes: "### Features\n\n- b (22222222)\n"}, date)
	want = "# Changelog\n\n## [v0.5.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.0) (2026-12-08)\n\n### Features\n\n- b (22222222)\n\n" +
		"## [v0.4.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.3) (2026-12-08)\n\n### Bug fixes\n\n- a (11111111)\n"
	if second != want {
		t.Fatalf("second entry %q", second)
	}
}

func TestSkillFollowsTheRelease(t *testing.T) {
	skill := "---\nmetadata:\n  version: \"0.4.2\"\n  targets: \"github.com/udibo/oauth2/go@v0.4.2\"\n---\ngo get github.com/udibo/oauth2/go@v0.4.2\ngo run github.com/udibo/oauth2/go/cmd/udibo-oauth2@v0.4.2 idp dev\nother/module@v0.4.2\n"
	got := skillAtVersion(skill, &plan{Tag: "go/v0.5.0"})
	want := "---\nmetadata:\n  version: \"0.5.0\"\n  targets: \"github.com/udibo/oauth2/go@v0.5.0\"\n---\ngo get github.com/udibo/oauth2/go@v0.5.0\ngo run github.com/udibo/oauth2/go/cmd/udibo-oauth2@v0.5.0 idp dev\nother/module@v0.4.2\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDocsFollowRelease(t *testing.T) {
	input := "go get github.com/udibo/oauth2/go/oauthtest@v0.1.1 github.com/udibo/oauth2/go@v0.1.1 gin@v0.1.1\n`github.com/udibo/oauth2/go@v0.2.0` github.com/udibo/oauth2/go@v0.3.0-rc.1 notgithub.com/udibo/oauth2/go@v1.2.3"
	want := "go get github.com/udibo/oauth2/go/oauthtest@v0.5.0 github.com/udibo/oauth2/go@v0.5.0 gin@v0.1.1\n`github.com/udibo/oauth2/go@v0.5.0` github.com/udibo/oauth2/go@v0.3.0-rc.1 notgithub.com/udibo/oauth2/go@v1.2.3"
	if got := docsAtVersion(input, &plan{Tag: "go/v0.5.0"}); got != want {
		t.Fatal(got)
	}
}
