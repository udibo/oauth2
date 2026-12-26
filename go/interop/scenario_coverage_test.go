//go:build interop

package interop_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

type scenarioRun func(t *testing.T, project, pattern, target, clientTarget string)

// Check the shared Go ledger against the scenarios the common runner actually
// executed. A scenario that unexpectedly passes or fails must be reconciled.
func TestSharedScenarios(t *testing.T) {
	passed := map[string]bool{}
	runCount := 0
	var mu sync.Mutex
	run := func(t *testing.T, project, pattern, target, clientTarget string) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "results.json")
		mu.Lock()
		runCount++
		number := runCount
		mu.Unlock()
		if dir := os.Getenv("GO_CONFORMANCE_REPORT_DIR"); dir != "" {
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			path, err := filepath.Abs(filepath.Join(dir, fmt.Sprintf("%02d-%s.json", number, project)))
			if err != nil {
				t.Fatal(err)
			}
			report = path
		}
		cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", project, "--testNamePattern", pattern, "--reporter=json", "--outputFile="+report)
		cmd.Dir = "../../conformance/runner"
		cmd.Env = append(os.Environ(), "CONFORMANCE_TARGET="+target, "CONFORMANCE_BFF_TARGET="+target, "CONFORMANCE_IDENTITY_TARGET="+target, "CONFORMANCE_CLIENT_TARGET="+clientTarget, "CONFORMANCE_LANG=go")
		if project == "identity" {
			harnessLog, err := os.Create(filepath.Join(t.TempDir(), "harness.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer harnessLog.Close()
			log.SetOutput(io.MultiWriter(os.Stderr, harnessLog))
			defer log.SetOutput(os.Stderr)
			cmd.Env = append(cmd.Env, "CONFORMANCE_HARNESS_LOG="+harnessLog.Name())
		}
		out, runErr := cmd.CombinedOutput()
		data, err := os.ReadFile(report)
		if err != nil {
			t.Fatalf("%s: %v (%v) %s", project, err, runErr, out)
		}
		var results struct {
			TestResults []struct {
				AssertionResults []struct {
					Title, Status   string
					FailureMessages []string
				}
			}
		}
		if err := json.Unmarshal(data, &results); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		count := 0
		for _, suite := range results.TestResults {
			for _, result := range suite.AssertionResults {
				if result.Status == "failed" {
					t.Errorf("%s: %s", result.Title, strings.Join(result.FailureMessages, "\n"))
				}
				if result.Status != "passed" || strings.Contains(result.Title, "[expected failure:") {
					continue
				}
				if id, _, ok := strings.Cut(result.Title, ": "); ok {
					passed[id] = true
					count++
				}
			}
		}
		if runErr != nil || count == 0 {
			t.Fatalf("%s runner matched %d passing scenarios: %v", project, count, runErr)
		}
	}
	t.Run("suites", func(t *testing.T) {
		for name, shared := range map[string]func(*testing.T, scenarioRun){
			"client":   sharedClient,
			"bearer":   sharedBearerScenarios,
			"dpop":     sharedDPoPResource,
			"server":   sharedGoAuthorizationServer,
			"bff":      sharedBFF,
			"identity": sharedIdentity,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				shared(t, run)
			})
		}
	})
	const root = "../../conformance"
	catalog := map[string]bool{}
	for _, dir := range []string{"scenarios", "client-scenarios", "cross-scenarios", "bff-scenarios", "identity-scenarios"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !(strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var f struct{ Scenarios []struct{ ID string } }
			if err = yaml.Unmarshal(data, &f); err != nil {
				return err
			}
			for _, s := range f.Scenarios {
				if catalog[s.ID] {
					t.Errorf("duplicate scenario %s", s.ID)
				}
				catalog[s.ID] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "expected-failures/go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var gaps []struct{ ID, Reason, Issue string }
	if err = json.Unmarshal(data, &gaps); err != nil {
		t.Fatal(err)
	}
	ledger := map[string]bool{}
	for _, g := range gaps {
		if ledger[g.ID] || !catalog[g.ID] || strings.TrimSpace(g.Reason) == "" || strings.TrimSpace(g.Issue) == "" {
			t.Errorf("invalid ledger entry %s", g.ID)
		}
		ledger[g.ID] = true
	}
	if data, err = os.ReadFile(filepath.Join(root, "identity-exclusions/go.yaml")); err == nil {
		var excluded []struct{ ID, Reason string }
		if err = yaml.Unmarshal(data, &excluded); err != nil {
			t.Fatal(err)
		}
		for _, e := range excluded {
			if ledger[e.ID] || !catalog[e.ID] || strings.TrimSpace(e.Reason) == "" {
				t.Errorf("invalid identity exclusion %s", e.ID)
			}
			ledger[e.ID] = true
		}
	}
	for id := range passed {
		if !catalog[id] {
			t.Errorf("unknown passing scenario %s", id)
		}
	}
	for id := range catalog {
		if passed[id] == ledger[id] {
			t.Errorf("%s: passed=%v ledger=%v", id, passed[id], ledger[id])
		}
	}
	t.Logf("%d shared scenarios: %d passing, %d ledgered", len(catalog), len(passed), len(ledger))
}
