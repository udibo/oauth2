// Command contractcoverage verifies the Go ledger against passing shared
// contract subtests. Run from go/ with go test -json output on stdin.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var tag = regexp.MustCompile(`\[contract:([a-z0-9][a-z0-9/-]*)\]$`)

var vectorTag = regexp.MustCompile(`\[vector:([a-z0-9-]+\.json)\]$`)

var specTag = regexp.MustCompile(`\[spec:([a-z0-9-]+\.yaml)\]$`)

func readYAML(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(b, dst)
}

func check(root, specRoot string, results io.Reader) error {
	files, err := filepath.Glob(filepath.Join(root, "contracts", "*.yaml"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("empty contract catalog")
	}
	listed := map[string]bool{}
	for _, f := range files {
		var suite struct{ Cases []struct{ ID string } }
		if err := readYAML(f, &suite); err != nil {
			return err
		}
		for _, c := range suite.Cases {
			if c.ID == "" || listed[c.ID] {
				return fmt.Errorf("%s: empty or duplicate contract %q", f, c.ID)
			}
			listed[c.ID] = true
		}
	}
	covered := map[string]bool{}
	passed := map[string]map[string]bool{}
	skipped := map[string][]string{}
	loadedVectors, loadedSpecs := map[string]bool{}, map[string]bool{}
	dec := json.NewDecoder(results)
	for {
		var event struct{ Action, Package, Test, Output string }
		err := dec.Decode(&event)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if event.Action == "fail" {
			return fmt.Errorf("go test failed: %s", event.Test)
		}
		if event.Action == "output" && event.Test != "" {
			if m := vectorTag.FindStringSubmatch(strings.TrimSpace(event.Output)); m != nil {
				loadedVectors[m[1]] = true
			}
			if m := specTag.FindStringSubmatch(strings.TrimSpace(event.Output)); m != nil {
				loadedSpecs[m[1]] = true
			}
		}
		if event.Action != "pass" && event.Action != "skip" {
			continue
		}
		if m := tag.FindStringSubmatch(event.Test); m != nil {
			if !listed[m[1]] {
				return fmt.Errorf("unknown contract result %s", m[1])
			}
			fixture := event.Package + " " + strings.TrimSuffix(event.Test, m[0])
			if event.Action == "skip" {
				skipped[m[1]] = append(skipped[m[1]], fixture)
				continue
			}
			if passed[fixture] == nil {
				passed[fixture] = map[string]bool{}
			}
			passed[fixture][m[1]] = true
			covered[m[1]] = true
		}
	}
	var gaps struct {
		IDs          []string
		Inapplicable []struct {
			ID, Reason string
			Requires   []string
		}
	}
	if err := readYAML(filepath.Join(root, "untested", "go.yaml"), &gaps); err != nil {
		return err
	}
	passing := len(covered)
	for _, profile := range gaps.Inapplicable {
		if !listed[profile.ID] || covered[profile.ID] || len(skipped[profile.ID]) == 0 || strings.TrimSpace(profile.Reason) == "" || len(profile.Requires) == 0 {
			return fmt.Errorf("invalid or stale Go profile %s", profile.ID)
		}
		for _, fixture := range skipped[profile.ID] {
			for _, required := range profile.Requires {
				if !passed[fixture][required] {
					return fmt.Errorf("%s: %s requires passing %s in the same fixture", fixture, profile.ID, required)
				}
			}
		}
		covered[profile.ID] = true
		delete(skipped, profile.ID)
	}
	for id := range skipped {
		return fmt.Errorf("unexpected skipped contract %s", id)
	}
	for _, id := range gaps.IDs {
		if !listed[id] || covered[id] {
			return fmt.Errorf("stale or duplicate Go ledger entry %s", id)
		}
		covered[id] = true
	}
	for id := range listed {
		if !covered[id] {
			return fmt.Errorf("missing Go contract result or ledger entry: %s", id)
		}
	}
	vectors, err := filepath.Glob(filepath.Join(root, "vectors", "*.json"))
	if err != nil {
		return err
	}
	if len(vectors) == 0 {
		return errors.New("empty vector catalog")
	}
	for _, path := range vectors {
		name := filepath.Base(path)
		if !loadedVectors[name] {
			return fmt.Errorf("no Go test loaded shared vector %s", name)
		}
		delete(loadedVectors, name)
	}
	for name := range loadedVectors {
		return fmt.Errorf("unknown Go vector result %s", name)
	}
	specs, err := filepath.Glob(filepath.Join(specRoot, "*.yaml"))
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return errors.New("empty spec catalog")
	}
	for _, path := range specs {
		name := filepath.Base(path)
		if !loadedSpecs[name] {
			return fmt.Errorf("no Go test loaded spec file %s", name)
		}
		delete(loadedSpecs, name)
	}
	for name := range loadedSpecs {
		return fmt.Errorf("unknown Go spec result %s", name)
	}
	fmt.Printf("%d shared vector files and %d spec files loaded\n", len(vectors), len(specs))
	fmt.Printf("%d shared contracts: %d passing, %d inapplicable profiles, %d untested\n", len(listed), passing, len(gaps.Inapplicable), len(gaps.IDs))
	return nil
}

func main() {
	if err := check("../conformance", "../spec", os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
