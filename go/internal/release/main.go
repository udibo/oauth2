// Command release decides the next Go module version from the commits on
// main since the last go/v* tag, the way the TypeScript release does: only
// commits that change a file the module ships count, and their conventional
// commit types choose the bump. Run from go/; it prints JSON with the tag
// and release notes, or nothing to release. With -changelog it also adds the
// release to the top of that changelog file.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type bump int

const (
	none bump = iota
	patch
	minor
	major
)

type commit struct {
	Hash, Message string
	Files         []string
}

type version struct{ Major, Minor, Patch int }

func (v version) String() string { return fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch) }

var semver = regexp.MustCompile(`^go/v(\d+)\.(\d+)\.(\d+)$`)

func parseTag(tag string) (version, bool) {
	m := semver.FindStringSubmatch(tag)
	if m == nil {
		return version{}, false
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	return version{n(m[1]), n(m[2]), n(m[3])}, true
}

func (v version) less(o version) bool {
	if v.Major != o.Major {
		return v.Major < o.Major
	}
	if v.Minor != o.Minor {
		return v.Minor < o.Minor
	}
	return v.Patch < o.Patch
}

// testOnly lists module paths that never reach an importer: tests, the
// conformance harnesses, CI tooling and contributor notes.
var testOnly = []string{
	"go/interop/", "go/scripts/", "go/cmd/conformance-server/",
	"go/internal/bffharness/", "go/internal/clientharness/", "go/internal/serverharness/",
	"go/internal/contractcoverage/", "go/internal/testvectors/", "go/internal/release/", "go/examples/",
}

// shipped reports whether a repository-root path changes what an importer of
// github.com/udibo/oauth2/go builds, runs or reads.
func shipped(file string) bool {
	if !strings.HasPrefix(file, "go/") || strings.HasSuffix(file, "_test.go") || strings.Contains(file, "/testdata/") {
		return false
	}
	for _, p := range testOnly {
		if strings.HasPrefix(file, p) {
			return false
		}
	}
	if strings.HasSuffix(file, ".md") {
		return file == "go/README.md" || strings.HasPrefix(file, "go/docs/")
	}
	return true
}

var header = regexp.MustCompile(`^(\w+)(?:\(([^)]*)\))?(!)?: (.+)$`)

// classify reads a conventional commit message. Before 1.0 a breaking
// change is a minor bump, as in the TypeScript release rules.
func classify(message string, stable bool) (bump, string, string) {
	lines := strings.Split(strings.TrimSpace(message), "\n")
	m := header.FindStringSubmatch(lines[0])
	if m == nil {
		return none, "", lines[0]
	}
	kind, scope, breaking, subject := m[1], m[2], m[3] == "!", m[4]
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "BREAKING CHANGE:") || strings.HasPrefix(line, "BREAKING-CHANGE:") {
			breaking = true
		}
	}
	switch {
	case breaking && stable:
		return major, "Breaking changes", subject
	case breaking:
		return minor, "Breaking changes", subject
	case kind == "feat":
		return minor, "Features", subject
	case kind == "fix":
		return patch, "Bug fixes", subject
	case kind == "perf":
		return patch, "Performance", subject
	case kind == "revert":
		return patch, "Reverts", subject
	case (kind == "build" || kind == "chore") && scope == "deps":
		return patch, "Dependencies", subject
	}
	return none, "", subject
}

type plan struct {
	Tag   string `json:"tag"`
	Notes string `json:"notes"`
}

func next(last version, commits []commit) *plan {
	level := none
	sections := map[string][]string{}
	for _, c := range commits {
		changes := false
		for _, f := range c.Files {
			if shipped(f) {
				changes = true
				break
			}
		}
		if !changes {
			continue
		}
		b, section, subject := classify(c.Message, last.Major >= 1)
		if b == none {
			continue
		}
		level = max(level, b)
		short := c.Hash
		if len(short) > 8 {
			short = short[:8]
		}
		sections[section] = append(sections[section], fmt.Sprintf("- %s (%s)", subject, short))
	}
	v := last
	switch level {
	case none:
		return nil
	case major:
		v = version{v.Major + 1, 0, 0}
	case minor:
		v = version{v.Major, v.Minor + 1, 0}
	case patch:
		v.Patch++
	}
	var notes strings.Builder
	for _, section := range []string{"Breaking changes", "Features", "Bug fixes", "Performance", "Reverts", "Dependencies"} {
		if len(sections[section]) == 0 {
			continue
		}
		sort.Strings(sections[section])
		fmt.Fprintf(&notes, "### %s\n\n%s\n\n", section, strings.Join(sections[section], "\n"))
	}
	return &plan{Tag: "go/" + v.String(), Notes: strings.TrimSpace(notes.String()) + "\n"}
}

func git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	return strings.TrimSpace(string(out)), err
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func run(head string) (*plan, error) {
	newer, err := git("tag", "--no-merged", head, "--list", "go/v*")
	if err != nil {
		return nil, err
	}
	if newer != "" {
		return nil, nil
	}
	merged, err := git("tag", "--merged", head, "--list", "go/v*")
	if err != nil {
		return nil, err
	}
	var last version
	lastTag := ""
	for _, tag := range lines(merged) {
		if v, ok := parseTag(tag); ok && (lastTag == "" || last.less(v)) {
			last, lastTag = v, tag
		}
	}
	if lastTag == "" {
		return nil, errors.New("no go/v* tag is an ancestor of " + head)
	}
	hashes, err := git("rev-list", "--reverse", lastTag+".."+head)
	if err != nil {
		return nil, err
	}
	var commits []commit
	for _, hash := range lines(hashes) {
		message, err := git("log", "-1", "--format=%B", hash)
		if err != nil {
			return nil, err
		}
		files, err := git("diff-tree", "--root", "--no-commit-id", "--name-only", "-r", hash)
		if err != nil {
			return nil, err
		}
		commits = append(commits, commit{hash, message, lines(files)})
	}
	return next(last, commits), nil
}

const changelogTitle = "# Changelog\n"

// withEntry returns changelog with the release added above every earlier one.
func withEntry(changelog string, p *plan, date time.Time) string {
	version := strings.TrimPrefix(p.Tag, "go/")
	entry := fmt.Sprintf("## [%s](https://github.com/udibo/oauth2/releases/tag/go%%2F%s) (%s)\n\n%s",
		version, version, date.Format("2006-01-02"), p.Notes)
	earlier := strings.TrimLeft(strings.TrimPrefix(changelog, changelogTitle), "\n")
	if earlier == "" {
		return changelogTitle + "\n" + entry
	}
	return changelogTitle + "\n" + entry + "\n" + earlier
}

var (
	skillVersion = regexp.MustCompile(`(?m)^  version: "[^"]*"$`)
	skillPin     = regexp.MustCompile(`(github\.com/udibo/oauth2/go(?:/[a-z0-9-/]+)?@)v\d+\.\d+\.\d+`)
)

// skillAtVersion points the agent skill's metadata and module pins at the
// release, so the skill shipped with a tag names that tag.
func skillAtVersion(skill string, p *plan) string {
	version := strings.TrimPrefix(p.Tag, "go/")
	skill = skillVersion.ReplaceAllLiteralString(skill, `  version: "`+strings.TrimPrefix(version, "v")+`"`)
	return skillPin.ReplaceAllString(skill, "${1}"+version)
}

// Only stage tracked docs changed by this release. The workflow otherwise
// stages the changelog and the skill by name.
func updateDocs(p *plan) error {
	names, err := git("ls-files", "-z", "--", "README.md", "docs/*.md")
	if err != nil {
		return err
	}
	changes := map[string]string{}
	for _, name := range strings.Split(strings.TrimSuffix(names, "\x00"), "\x00") {
		if name == "" {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		updated := docsAtVersion(string(data), p)
		if updated != string(data) {
			if _, err := git("diff", "--quiet", "HEAD", "--", name); err != nil {
				return fmt.Errorf("check clean document %s: %w", name, err)
			}
			changes[name] = updated
		}
	}
	for name, content := range changes {
		if err := os.WriteFile(name, []byte(content), 0644); err != nil {
			return err
		}
		if _, err := git("add", "--", name); err != nil {
			return err
		}
	}
	return nil
}

func docsAtVersion(source string, p *plan) string {
	var out strings.Builder
	start := 0
	for _, m := range skillPin.FindAllStringSubmatchIndex(source, -1) {
		if m[0] > 0 && !strings.ContainsRune(" \t\r\n'\"\x60(", rune(source[m[0]-1])) {
			continue
		}
		if m[1] < len(source) && !strings.ContainsRune(" \t\r\n'\"\x60)", rune(source[m[1]])) {
			continue
		}
		out.WriteString(source[start:m[3]])
		out.WriteString(strings.TrimPrefix(p.Tag, "go/"))
		start = m[1]
	}
	out.WriteString(source[start:])
	return out.String()
}

func main() {
	changelog := flag.String("changelog", "", "changelog file to add the release to")
	skill := flag.String("skill", "", "agent skill whose version and pins follow the release")
	flag.Parse()
	head := "HEAD"
	if flag.NArg() > 0 {
		head = flag.Arg(0)
	}
	p, err := run(head)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if p == nil {
		return
	}
	if *changelog != "" {
		existing, err := os.ReadFile(*changelog)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*changelog, []byte(withEntry(string(existing), p, time.Now().UTC())), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *skill != "" {
		if err := updateDocs(p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		existing, err := os.ReadFile(*skill)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*skill, []byte(skillAtVersion(string(existing), p)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(p); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
