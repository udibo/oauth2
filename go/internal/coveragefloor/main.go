// Command coveragefloor prints statement coverage per package from a Go
// coverage profile and fails when the total or a package falls below its floor
// in coverage-floors.json. Run from go/:
//
//	go run ./internal/coveragefloor coverage.out
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const module = "github.com/udibo/oauth2/go"

type floors struct {
	Total    float64            `json:"total"`
	Packages map[string]float64 `json:"packages"`
}

type tally struct {
	statements, covered int
}

func (t tally) percent() float64 {
	if t.statements == 0 {
		return 100
	}
	return 100 * float64(t.covered) / float64(t.statements)
}

type block struct {
	statements int
	covered    bool
}

// parseProfile merges duplicate blocks, which a -coverpkg run writes once per
// test binary, so a block counts as covered when any test binary reached it.
func parseProfile(r io.Reader) (map[string]tally, error) {
	blocks := map[string]*block{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			first = false
			if !strings.HasPrefix(line, "mode: ") {
				return nil, errors.New("not a Go coverage profile")
			}
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("malformed profile line %q", line)
		}
		statements, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("malformed profile line %q", line)
		}
		count, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("malformed profile line %q", line)
		}
		b, ok := blocks[fields[0]]
		if !ok {
			b = &block{statements: statements}
			blocks[fields[0]] = b
		}
		b.covered = b.covered || count > 0
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	packages := map[string]tally{}
	for key, b := range blocks {
		file, _, _ := strings.Cut(key, ":")
		pkg := packageName(path.Dir(file))
		t := packages[pkg]
		t.statements += b.statements
		if b.covered {
			t.covered += b.statements
		}
		packages[pkg] = t
	}
	return packages, nil
}

func packageName(importPath string) string {
	if importPath == module {
		return "."
	}
	return strings.TrimPrefix(importPath, module+"/")
}

func check(packages map[string]tally, want floors, out io.Writer) error {
	names := make([]string, 0, len(packages))
	var total tally
	for name, t := range packages {
		names = append(names, name)
		total.statements += t.statements
		total.covered += t.covered
	}
	sort.Strings(names)
	var failures []string
	fmt.Fprintln(out, "| Package | Statements | Covered | Coverage | Floor |")
	fmt.Fprintln(out, "| --- | ---: | ---: | ---: | ---: |")
	for _, name := range names {
		t := packages[name]
		floor, ok := want.Packages[name]
		floorText := fmt.Sprintf("%.1f%%", floor)
		switch {
		case !ok:
			floorText = "missing"
			failures = append(failures, fmt.Sprintf("%s has no floor in coverage-floors.json", name))
		case t.percent() < floor:
			failures = append(failures, fmt.Sprintf("%s is at %.2f%%, under its %.1f%% floor", name, t.percent(), floor))
		}
		fmt.Fprintf(out, "| `%s` | %d | %d | %.2f%% | %s |\n", name, t.statements, t.covered, t.percent(), floorText)
	}
	fmt.Fprintf(out, "| **Total** | %d | %d | %.2f%% | %.1f%% |\n", total.statements, total.covered, total.percent(), want.Total)
	if total.percent() < want.Total {
		failures = append(failures, fmt.Sprintf("total is at %.2f%%, under its %.1f%% floor", total.percent(), want.Total))
	}
	for name := range want.Packages {
		if _, ok := packages[name]; !ok {
			failures = append(failures, fmt.Sprintf("%s has a floor but no coverage data", name))
		}
	}
	if len(failures) > 0 {
		sort.Strings(failures)
		return errors.New(strings.Join(failures, "\n"))
	}
	return nil
}

func run(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: coveragefloor <coverage profile>")
	}
	profile, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer profile.Close()
	packages, err := parseProfile(profile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile("coverage-floors.json")
	if err != nil {
		return err
	}
	var want floors
	if err := json.Unmarshal(raw, &want); err != nil {
		return fmt.Errorf("coverage-floors.json: %w", err)
	}
	writers := []io.Writer{out}
	if summary := os.Getenv("GITHUB_STEP_SUMMARY"); summary != "" {
		f, err := os.OpenFile(summary, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		fmt.Fprintln(f, "### Go coverage")
		fmt.Fprintln(f)
		writers = append(writers, f)
	}
	return check(packages, want, io.MultiWriter(writers...))
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
