package main

import (
	"strings"
	"testing"
)

const profile = `mode: atomic
github.com/udibo/oauth2/go/scope.go:1.1,2.2 3 0
github.com/udibo/oauth2/go/scope.go:1.1,2.2 3 4
github.com/udibo/oauth2/go/scope.go:3.1,4.2 1 0
github.com/udibo/oauth2/go/bff/bff.go:1.1,2.2 2 1
`

func TestABlockReachedByAnyTestBinaryCountsAsCovered(t *testing.T) {
	packages, err := parseProfile(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	if got := packages["."]; got != (tally{statements: 4, covered: 3}) {
		t.Fatalf("root package = %+v", got)
	}
	if got := packages["bff"]; got != (tally{statements: 2, covered: 2}) {
		t.Fatalf("bff package = %+v", got)
	}
}

func TestPassesAtOrAboveEveryFloor(t *testing.T) {
	packages, _ := parseProfile(strings.NewReader(profile))
	var out strings.Builder
	err := check(packages, packages, floors{Total: 83.3, Packages: map[string]float64{".": 75, "bff": 100}}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "| **Total** | 6 | 5 | 83.33% | 83.33% | 83.3% |") {
		t.Fatalf("summary:\n%s", out.String())
	}
}

func TestFailsUnderAPackageFloorOrTheTotalFloor(t *testing.T) {
	packages, _ := parseProfile(strings.NewReader(profile))
	err := check(packages, packages, floors{Total: 90, Packages: map[string]float64{".": 80, "bff": 100}}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), ". is at 75.00%") || !strings.Contains(err.Error(), "total is at 83.33%") {
		t.Fatalf("err = %v", err)
	}
}

func TestFailsWhenAPackageHasNoFloorOrAFloorHasNoPackage(t *testing.T) {
	packages, _ := parseProfile(strings.NewReader(profile))
	err := check(packages, packages, floors{Packages: map[string]float64{".": 0, "gone": 0}}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "bff has no floor") || !strings.Contains(err.Error(), "gone has a floor but no coverage data") {
		t.Fatalf("err = %v", err)
	}
}

func TestRefusesAFileThatIsNotACoverageProfile(t *testing.T) {
	if _, err := parseProfile(strings.NewReader("hello\n")); err == nil {
		t.Fatal("parsed a non-profile")
	}
}

func TestMergesSharedSuiteProfilesAndShowsUnitTestsAlone(t *testing.T) {
	unit := "mode: atomic\ngithub.com/udibo/oauth2/go/scope.go:1.1,2.2 3 1\ngithub.com/udibo/oauth2/go/scope.go:3.1,4.2 1 0\n"
	shared := "mode: atomic\ngithub.com/udibo/oauth2/go/scope.go:3.1,4.2 1 2\n"
	alone, _ := parseProfile(strings.NewReader(unit))
	merged, err := parseProfile(strings.NewReader(unit), strings.NewReader(shared))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := check(merged, alone, floors{Total: 100, Packages: map[string]float64{".": 100}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "| `.` | 4 | 4 | 100.00% | 75.00% | 100.0% |") {
		t.Fatalf("summary:\n%s", out.String())
	}
}
