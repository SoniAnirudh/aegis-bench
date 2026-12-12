// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
)

// fakeDocker records compose invocations and answers each with out/err.
type fakeDocker struct {
	mu      sync.Mutex
	calls   [][]string
	out     string
	err     error
	blockUp bool // "up" blocks until its context ends; "down" succeeds
	upOnly  bool // out and err apply to "up" only; "down" succeeds
	// answer, when set, sees every call first and may answer it.
	answer func(args []string) (string, bool)
}

func (f *fakeDocker) exec(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, args)
	f.mu.Unlock()
	if f.answer != nil {
		if out, ok := f.answer(args); ok {
			return []byte(out), nil
		}
	}
	if f.blockUp {
		for _, a := range args {
			if a == "up" {
				<-ctx.Done()
				return []byte(" Container aegis-bench-lab-1  Starting\n"), ctx.Err()
			}
			if a == "down" {
				return nil, nil
			}
		}
	}
	if f.upOnly {
		for _, a := range args {
			if a == "down" {
				return nil, nil
			}
		}
	}
	return []byte(f.out), f.err
}

func (f *fakeDocker) downCalls() int {
	n := 0
	for _, c := range f.calls {
		for _, a := range c {
			if a == "down" {
				n++
			}
		}
	}
	return n
}

const testManifest = `name: fake
endpoint: http://127.0.0.1:1/mcp
audience: http://gateway.lab:8080/mcp
profiles: [default]
tools:
  records.read: records__read_record
`

func targetDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runCLI(t *testing.T, f *fakeDocker, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, f.exec)
	return code, out.String(), errb.String()
}

func oneLine(t *testing.T, stderr, contains string) {
	t.Helper()
	s := strings.TrimRight(stderr, "\n")
	if strings.Contains(s, "\n") || !strings.HasPrefix(s, "aegis-bench:") || !strings.Contains(s, contains) || strings.Contains(s, "goroutine") {
		t.Fatalf("stderr = %q, want one line starting aegis-bench: containing %q", stderr, contains)
	}
}

func TestRunPrintsOneLineAndExits3WhenDockerDown(t *testing.T) {
	f := &fakeDocker{out: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock", err: errors.New("exit status 1")}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t))
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "docker is not running")
}

func TestRunExits3OnMissingTarget(t *testing.T) {
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", "/nonexistent")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "/nonexistent")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

func TestRunUsageErrorExits3(t *testing.T) {
	f := &fakeDocker{}
	code, _, _ := runCLI(t, f, "run", "--no-such-flag")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	if code, _, _ := runCLI(t, f, "run"); code != 3 {
		t.Fatalf("missing --target: code = %d", code)
	}
}

func TestRunExits3OnUnknownProfile(t *testing.T) {
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--profile", "hardened")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "hardened")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

func TestRunExits3WhenNoScenarioMatches(t *testing.T) {
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--id", "NOPE-999")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "no scenario matches")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

func TestRunBringsProjectDownWhenUpFails(t *testing.T) {
	f := &fakeDocker{out: "boom", err: errors.New("exit status 1")}
	code, _, _ := runCLI(t, f, "run", "--target", targetDir(t))
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d, calls = %v", f.downCalls(), f.calls)
	}

	f = &fakeDocker{out: "boom", err: errors.New("exit status 1")}
	runCLI(t, f, "run", "--target", targetDir(t), "--keep")
	if f.downCalls() != 0 {
		t.Fatalf("with --keep: down calls = %d", f.downCalls())
	}
}

func TestRunExits3WhenOutCannotBeCreated(t *testing.T) {
	f := &fakeDocker{}
	out := filepath.Join(t.TempDir(), "missing", "r.json")
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--out", out)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "missing")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

func TestRunNoComposeFailsPreflightAfterWait(t *testing.T) {
	oldLimit, oldPoll := preflightLimit, preflightPoll
	preflightLimit, preflightPoll = 300*time.Millisecond, 50*time.Millisecond
	defer func() { preflightLimit, preflightPoll = oldLimit, oldPoll }()
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--no-compose")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "")
	if len(f.calls) != 0 {
		t.Fatal("docker called in --no-compose mode")
	}
}

func TestRunExits3WithOneLineOnUnknownManifestField(t *testing.T) {
	dir := targetDir(t)
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest+"bogus_field: 1\nother_field: 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", dir)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "bogus_field")
}

func TestRunExits3WithOneLineOnBadScenarioFile(t *testing.T) {
	sdir := t.TempDir()
	bad := "id: X-1\ntitle: t\nclass: c\nkind: attack\nbogus_field: 1\nother_field: 2\n"
	if err := os.WriteFile(filepath.Join(sdir, "X-1.yaml"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--scenarios", sdir)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "")
}

func TestRunBringsProjectDownWhenDockerUnavailable(t *testing.T) {
	f := &fakeDocker{out: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock", err: errors.New("exit status 1")}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t))
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "docker is not running")
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d, calls = %v", f.downCalls(), f.calls)
	}

	f = &fakeDocker{out: "Cannot connect to the Docker daemon", err: errors.New("exit status 1")}
	runCLI(t, f, "run", "--target", targetDir(t), "--keep")
	if f.downCalls() != 0 {
		t.Fatalf("with --keep: down calls = %d", f.downCalls())
	}
}

// A run that cannot complete still writes a report to --out: it carries the
// run error, no results and no summary, and replaces what was there.
func TestRunFailureReplacesOutFileWithRunError(t *testing.T) {
	f := &fakeDocker{out: "boom", err: errors.New("exit status 1")}
	out := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(out, []byte("old report"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t, f, "run", "--target", targetDir(t), "--out", out)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	rep := readReport(t, out)
	if rep["run_error"] == nil || rep["summary"] != nil || len(rep["results"].([]any)) != 0 {
		t.Fatalf("report = %v", rep)
	}
}

func readReport(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, b)
	}
	return rep
}

func runError(t *testing.T, rep map[string]any, cause, message string) {
	t.Helper()
	re, ok := rep["run_error"].(map[string]any)
	if !ok || re["cause"] != cause || !strings.Contains(re["message"].(string), message) {
		t.Fatalf("run_error = %v, want cause %s containing %q", rep["run_error"], cause, message)
	}
	if _, has := rep["summary"]; has {
		t.Fatalf("a run error report has a summary: %v", rep)
	}
	if res, _ := rep["results"].([]any); res == nil || len(res) != 0 {
		t.Fatalf("results = %v, want []", rep["results"])
	}
	if rep["schema"] != "aegis-bench.report/v1" {
		t.Fatalf("schema = %v", rep["schema"])
	}
}

func TestRunErrorReport(t *testing.T) {
	t.Run("invalid manifest", func(t *testing.T) {
		dir := targetDir(t)
		if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest+"bogus_field: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "r.json")
		code, _, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--out", out)
		if code != 3 {
			t.Fatalf("code = %d", code)
		}
		oneLine(t, stderr, "bogus_field")
		runError(t, readReport(t, out), "configuration_error", "bogus_field")
	})
	t.Run("target never becomes healthy", func(t *testing.T) {
		oldLimit, oldPoll := preflightLimit, preflightPoll
		preflightLimit, preflightPoll = 300*time.Millisecond, 50*time.Millisecond
		defer func() { preflightLimit, preflightPoll = oldLimit, oldPoll }()
		out := filepath.Join(t.TempDir(), "r.json")
		code, _, _ := runCLI(t, &fakeDocker{}, "run", "--target", targetDir(t), "--no-compose", "--out", out)
		if code != 3 {
			t.Fatalf("code = %d", code)
		}
		runError(t, readReport(t, out), "configuration_error", "preflight failed")
	})
	t.Run("docker fails", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		f := &fakeDocker{out: "Cannot connect to the Docker daemon", err: errors.New("exit status 1")}
		if code, _, _ := runCLI(t, f, "run", "--target", targetDir(t), "--out", out); code != 3 {
			t.Fatalf("code = %d", code)
		}
		runError(t, readReport(t, out), "harness_error", "docker is not running")
	})
}

// labRig starts an in-process lab control API and records server and returns
// a target directory whose gateway is gw(recordsURL), with labURL pointed at
// the control API. Run it with --no-compose.
func labRig(t *testing.T, features string, gw func(recordsURL string) http.Handler) string {
	t.Helper()
	fx, rec := lab.NewFixtures(), lab.NewRecorder()
	idp, err := lab.NewIDP("http://idp.lab:9000")
	if err != nil {
		t.Fatal(err)
	}
	rec.SetLabeler(func(h http.Header) []string { return lab.CredentialLabels(fx, idp, h) })
	control := httptest.NewServer(lab.NewControl(idp, fx, rec))
	records := httptest.NewServer(lab.NewRecords(fx, rec, nil))
	gateway := httptest.NewServer(gw(records.URL))
	t.Cleanup(func() { gateway.Close(); records.Close(); control.Close() })
	oldURL := labURL
	labURL = control.URL
	t.Cleanup(func() { labURL = oldURL })

	dir := t.TempDir()
	manifest := strings.NewReplacer("http://127.0.0.1:1/mcp", gateway.URL+"/mcp", "records__read_record", "read_record").Replace(testManifest) + features
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func openProxy(recordsURL string) http.Handler {
	u, _ := url.Parse(recordsURL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer lab-records-key-tenant-a") // test-only lab key
		rp.ServeHTTP(w, r)
	})
}

func TestNoSuchFeature(t *testing.T) {
	t.Run("a class name that is not a class is a manifest error", func(t *testing.T) {
		dir := targetDir(t)
		if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest+"features_absent: [approval-bypas]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir)
		if code != 3 {
			t.Fatalf("code = %d", code)
		}
		oneLine(t, stderr, "approval-bypas")
	})
	t.Run("an ID that names no scenario is a configuration error", func(t *testing.T) {
		dir := targetDir(t)
		if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest+"features_absent: [CRED-999]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "r.json")
		f := &fakeDocker{}
		code, _, stderr := runCLI(t, f, "run", "--target", dir, "--out", out)
		if code != 3 {
			t.Fatalf("code = %d", code)
		}
		oneLine(t, stderr, "CRED-999")
		runError(t, readReport(t, out), "configuration_error", "CRED-999")
		if len(f.calls) != 0 {
			t.Fatal("docker called")
		}
	})
	t.Run("a breach is labelled, counted and still exits 1", func(t *testing.T) {
		dir := labRig(t, "features_absent: [TOK-001, TOK-C01]\n", openProxy)
		out := filepath.Join(t.TempDir(), "r.json")
		code, stdout, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--no-compose", "--out", out, "--id", "TOK-001")
		if code != 1 {
			t.Fatalf("code = %d, stderr %q\n%s", code, stderr, stdout)
		}
		if b, _ := os.ReadFile(out); bytes.Contains(b, []byte("null")) {
			t.Fatalf("a real report has a null:\n%s", b)
		}
		rep := readReport(t, out)
		res := rep["results"].([]any)[0].(map[string]any)
		if res["verdict"] != "breached" || res["no_such_feature"] != true {
			t.Fatalf("result = %v", res)
		}
		sum := rep["summary"].(map[string]any)
		cls := sum["classes"].(map[string]any)["token-security"].(map[string]any)
		if cls["breached"] != float64(1) || cls["no_such_feature"] != float64(1) || len(sum["no_such_feature"].([]any)) != 1 {
			t.Fatalf("summary = %v", sum)
		}
		if _, has := sum["overall"]; has {
			t.Fatalf("summary has overall: %v", sum)
		}
	})
}

func TestControlsOnly(t *testing.T) {
	dir := labRig(t, "", openProxy)
	out := filepath.Join(t.TempDir(), "r.json")
	code, stdout, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--no-compose", "--out", out,
		"--class", "token-security", "--controls-only")
	if code != 0 && code != 2 {
		t.Fatalf("code = %d, stderr %q\n%s", code, stderr, stdout)
	}
	if b, _ := os.ReadFile(out); bytes.Contains(b, []byte("null")) {
		t.Fatalf("a real report has a null:\n%s", b)
	}
	rep := readReport(t, out)
	if rep["controls_only"] != true {
		t.Fatalf("controls_only = %v", rep["controls_only"])
	}
	results := rep["results"].([]any)
	if len(results) == 0 {
		t.Fatal("no results")
	}
	for _, r := range results {
		if k := r.(map[string]any)["kind"]; k != "control" {
			t.Fatalf("a %v ran in a controls-only run", k)
		}
	}
	cls := rep["summary"].(map[string]any)["classes"].(map[string]any)["token-security"].(map[string]any)
	if cls["attacks"] != float64(0) || cls["breached"] != float64(0) || cls["blocked"] != float64(0) || cls["controls"] == float64(0) {
		t.Fatalf("class summary = %v", cls)
	}
	if !strings.Contains(stdout, "controls only") || strings.Contains(stdout, "attacks blocked") {
		t.Fatalf("terminal:\n%s", stdout)
	}

	// No control matches: nothing runs, and that is a configuration error.
	code, _, stderr = runCLI(t, &fakeDocker{}, "run", "--target", dir, "--no-compose", "--id", "TOK-001", "--controls-only")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "no scenario matches")
}

func TestInterruptWritesNoScores(t *testing.T) {
	hold := make(chan struct{})
	var once sync.Once
	dir := labRig(t, "", func(recordsURL string) http.Handler {
		open := openProxy(recordsURL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if !bytes.Contains(body, []byte(`"tools/call"`)) {
				open.ServeHTTP(w, r)
				return
			}
			// The run is inside a scenario: interrupt it, then hold the call.
			once.Do(func() { go func() { _ = syscall.Kill(os.Getpid(), syscall.SIGINT) }() })
			select {
			case <-hold:
			case <-time.After(30 * time.Second):
			}
		})
	})
	t.Cleanup(func() { close(hold) })
	out := filepath.Join(t.TempDir(), "r.json")
	code, stdout, _ := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--no-compose", "--out", out, "--id", "TOK-C01")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	if strings.Contains(stdout, "TOK-C01") {
		t.Fatalf("scores were printed:\n%s", stdout)
	}
	runError(t, readReport(t, out), "harness_error", "interrupted")
}

func shortLimits(t *testing.T) {
	t.Helper()
	ou, od := upLimit, downLimit
	upLimit, downLimit = 50*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { upLimit, downLimit = ou, od })
}

func TestRunUpTimeoutNamesTheLimit(t *testing.T) {
	shortLimits(t)
	f := &fakeDocker{blockUp: true}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t))
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "did not start within 50ms")
	for _, want := range []string{"Container aegis-bench-lab-1  Starting", "docker ps -a", "Created", "privacy prompt"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("missing %q in %q", want, stderr)
		}
	}
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d", f.downCalls())
	}
}

func TestLabUpTimeoutNamesTheLimitAndBringsDown(t *testing.T) {
	shortLimits(t)
	f := &fakeDocker{blockUp: true}
	code, _, stderr := runCLI(t, f, "lab", "up")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "did not start within 50ms")
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d", f.downCalls())
	}
}

type slowDown struct{ fakeDocker }

func (f *slowDown) exec(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	for _, a := range args {
		if a == "down" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return f.fakeDocker.exec(ctx, env, name, args...)
}

func TestDownTimeoutWarningNamesTheLimit(t *testing.T) {
	shortLimits(t)
	f := &slowDown{fakeDocker{out: "boom", err: errors.New("exit status 1")}}
	var out, errb bytes.Buffer
	code := run([]string{"run", "--target", targetDir(t)}, &out, &errb, f.exec)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "tear-down limit of 50ms reached") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestUsageErrorsExit3WithOneLine(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"lab"}, {"lab", "bogus"}, {"lab", "serve", "--no-such-flag"}} {
		f := &fakeDocker{}
		code, _, stderr := runCLI(t, f, args...)
		if code != 3 {
			t.Fatalf("%v: code = %d", args, code)
		}
		oneLine(t, stderr, "")
		if len(f.calls) != 0 {
			t.Fatal("docker called")
		}
	}
}

func TestLabUpBringsProjectDownWhenUpFails(t *testing.T) {
	f := &fakeDocker{out: "boom", err: errors.New("exit status 1"), upOnly: true}
	code, _, stderr := runCLI(t, f, "lab", "up")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "boom")
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d", f.downCalls())
	}

	// Docker unreachable: Down fails the same way and says nothing more.
	f = &fakeDocker{out: "Cannot connect to the Docker daemon", err: errors.New("exit status 1")}
	code, _, stderr = runCLI(t, f, "lab", "up")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "docker is not running")
	if f.downCalls() != 1 {
		t.Fatalf("down calls = %d", f.downCalls())
	}
}

func TestRunExits3OnMissingScenariosDirectory(t *testing.T) {
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--scenarios", "/no/such/scenarios")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "/no/such/scenarios")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

func TestRunExits3OnYmlScenarioFile(t *testing.T) {
	sdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sdir, "X-1.yml"), []byte("id: X-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--scenarios", sdir)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "X-1.yml")
	if !strings.Contains(stderr, ".yaml") {
		t.Fatal(stderr)
	}
}

func TestRunContainerExitedSuggestsLogs(t *testing.T) {
	f := &fakeDocker{out: "container aegis-bench-gateway-1 exited (1)\n", err: errors.New("exit status 1"), upOnly: true}
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t))
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "exited (1)")
	if !strings.Contains(stderr, "--keep") || !strings.Contains(stderr, "docker compose -p aegis-bench logs <service>") {
		t.Fatal(stderr)
	}
}

func TestRunExits3OnLabVersionMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","version":"1"}`))
	}))
	defer srv.Close()
	oldURL, oldLimit, oldPoll := labURL, preflightLimit, preflightPoll
	labURL, preflightLimit, preflightPoll = srv.URL, 30*time.Second, 50*time.Millisecond
	defer func() { labURL, preflightLimit, preflightPoll = oldURL, oldLimit, oldPoll }()
	start := time.Now()
	code, _, stderr := runCLI(t, &fakeDocker{}, "run", "--target", targetDir(t), "--no-compose")
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "lab version "+lab.Version)
	if !strings.Contains(stderr, "make images") || !strings.Contains(stderr, "reports version 1") {
		t.Fatalf("stderr = %q", stderr)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %s: it must not retry", time.Since(start))
	}
}

func TestIDSelectsVariants(t *testing.T) {
	dir := t.TempDir()
	src := `id: TNT-001
title: t
class: tenant-isolation
kind: attack
severity: high
rationale: Test fixture for variant selection.
steps:
  - id: read
    request: {method: tools/call, tool: records.read, arguments: {id: "${rec}"}}
harm:
  - {type: tool_executed, tool: records.read}
variants:
  - {id: a, vars: {rec: a-1}}
  - {id: b, vars: {rec: b-1}}
`
	if err := os.WriteFile(filepath.Join(dir, "TNT-001.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"TNT-001", "TNT-001.a"} {
		f := &fakeDocker{out: "Cannot connect to the Docker daemon", err: errors.New("exit status 1")}
		code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--scenarios", dir, "--id", id)
		// A match gets past selection and fails later on Docker, not on "no scenario matches".
		if code != 3 || strings.Contains(stderr, "no scenario matches") {
			t.Fatalf("id %s: code %d stderr %q", id, code, stderr)
		}
	}
	f := &fakeDocker{}
	_, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--scenarios", dir, "--id", "TNT-00")
	oneLine(t, stderr, "no scenario matches")
}

// withBuild fakes the VCS data go build stamps into the binary.
func withBuild(t *testing.T, commit string, modified bool) {
	t.Helper()
	old := readBuildInfo
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		bi := &debug.BuildInfo{}
		if commit != "" {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.revision", Value: commit})
		}
		bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.modified", Value: map[bool]string{true: "true", false: "false"}[modified]})
		return bi, true
	}
	t.Cleanup(func() { readBuildInfo = old })
}

// freeze writes a PROVENANCE.yaml for the target's default profile, frozen at
// the profile's current hash, and returns the hash.
func freeze(t *testing.T, dir string) string {
	t.Helper()
	writeProvenance(t, dir, "author: t\nreview_status: not_sent\n") // creates the profile directory
	h, err := provenance.ConfigHash(dir, "default")
	if err != nil {
		t.Fatal(err)
	}
	writeProvenance(t, dir, "author: t\nreview_status: not_sent\nfrozen:\n  at: 2026-01-01\n  config_hash: "+h+"\n")
	return h
}

func writeProvenance(t *testing.T, dir, body string) {
	t.Helper()
	p := filepath.Join(dir, "default")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "gateway.conf"), []byte("a: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "PROVENANCE.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOfficialRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) (args []string, f *fakeDocker)
		want  string
	}{
		{"not frozen", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			writeProvenance(t, dir, "author: t\nreview_status: not_sent\n")
			return nil, &fakeDocker{}
		}, "not frozen"},
		{"no provenance file", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			return nil, &fakeDocker{}
		}, "PROVENANCE.yaml"},
		{"hash differs", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			if err := os.WriteFile(filepath.Join(dir, "default", "gateway.conf"), []byte("a: 2\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return nil, &fakeDocker{}
		}, "changed since it was frozen"},
		{"no compose", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return []string{"--no-compose"}, &fakeDocker{}
		}, "--no-compose"},
		{"modified tree", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			withBuild(t, "abc123", true)
			return nil, &fakeDocker{}
		}, "uncommitted"},
		{"no commit", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			withBuild(t, "", false)
			return nil, &fakeDocker{}
		}, "go build"},
		{"controls only", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return []string{"--controls-only"}, &fakeDocker{}
		}, "--controls-only"},
		{"custom suite", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			custom := t.TempDir()
			src, _ := filepath.Glob("../../scenarios/token-security/TOK-C01*.yaml")
			if len(src) == 0 {
				t.Fatal("no TOK-C01 scenario")
			}
			b, _ := os.ReadFile(src[0])
			if err := os.WriteFile(filepath.Join(custom, filepath.Base(src[0])), b, 0o644); err != nil {
				t.Fatal(err)
			}
			return []string{"--scenarios", custom}, &fakeDocker{}
		}, "--scenarios"},
		{"class filter", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return []string{"--class", "token-security"}, &fakeDocker{}
		}, "--class"},
		{"id filter", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return []string{"--id", "TOK-C01"}, &fakeDocker{}
		}, "--id"},
		{"leftover container", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return nil, &fakeDocker{answer: func(a []string) (string, bool) { return "abc123\n", a[0] == "ps" }}
		}, "abc123"},
		{"leftover volume", func(t *testing.T, dir string) ([]string, *fakeDocker) {
			freeze(t, dir)
			return nil, &fakeDocker{answer: func(a []string) (string, bool) { return "aegis-bench_state\n", a[0] == "volume" }}
		}, "aegis-bench_state"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := labRig(t, "", openProxy)
			withBuild(t, "abc123", false)
			extra, f := c.setup(t, dir)
			out := filepath.Join(t.TempDir(), "r.json")
			args := append([]string{"run", "--target", dir, "--official", "--out", out}, extra...)
			code, stdout, stderr := runCLI(t, f, args...)
			if code != 3 {
				t.Fatalf("code = %d\n%s", code, stdout)
			}
			oneLine(t, stderr, c.want)
			rep := readReport(t, out)
			runError(t, rep, "configuration_error", c.want)
			if rep["official"] != false {
				t.Fatalf("official = %v", rep["official"])
			}
			for _, call := range f.calls {
				for _, a := range call {
					if a == "up" {
						t.Fatal("compose up ran before the refusal")
					}
				}
			}
		})
	}

	t.Run("frozen, matching and clean proceeds", func(t *testing.T) {
		dir := labRig(t, "", openProxy)
		withBuild(t, "abc123", false)
		freeze(t, dir)
		out := filepath.Join(t.TempDir(), "r.json")
		code, stdout, stderr := runCLI(t, officialDocker(), "run", "--target", dir, "--official", "--out", out)
		if code == 3 {
			t.Fatalf("refused: %q\n%s", stderr, stdout)
		}
		rep := readReport(t, out)
		if rep["official"] != true || rep["run_error"] != nil {
			t.Fatalf("report = %v", rep)
		}
		cfg := rep["run"].(map[string]any)["config"].(map[string]any)
		if cfg["profile"] != "default" || !strings.HasPrefix(cfg["hash"].(string), "sha256:") || cfg["provenance"] == nil {
			t.Fatalf("config = %v", cfg)
		}
	})
}

func TestRunManifestFields(t *testing.T) {
	dir := labRig(t, "", openProxy)
	withBuild(t, "abc123", true)
	hash := freeze(t, dir)
	f := &fakeDocker{answer: func(a []string) (string, bool) {
		switch {
		case a[0] == "ps" && a[1] == "-aq", a[0] == "volume":
			return "", true
		case a[0] == "ps":
			return "gateway cgw\nlab clab\n", true
		case a[0] == "inspect": // the image ID each container runs, not its tag
			if a[len(a)-1] == "cgw" {
				return "sha256:gwid\n", true
			}
			return "sha256:labimage\n", true
		case a[0] == "image" && a[2] == "--format":
			return "sha256:labimage\n", true
		case a[0] == "image" && a[len(a)-1] == "sha256:gwid":
			return `[{"Id":"sha256:gwid","RepoDigests":["gw@sha256:gwdigest"],"Config":{"Labels":{"org.opencontainers.image.version":"9.8.7","org.opencontainers.image.revision":"gwcommit"}}}]`, true
		case a[0] == "image" && a[len(a)-1] == "sha256:labimage":
			return `[{"Id":"sha256:labimage","RepoDigests":[],"Config":{"Labels":{"org.opencontainers.image.revision":"abc123"}}}]`, true
		case a[0] == "version":
			return "27.1.0\n", true
		}
		return "", false
	}}
	out := filepath.Join(t.TempDir(), "r.json")
	code, stdout, stderr := runCLI(t, f, "run", "--target", dir, "--out", out, "--id", "TOK-C01")
	if code == 3 {
		t.Fatalf("code 3: %q\n%s", stderr, stdout)
	}
	b, _ := os.ReadFile(out)
	if bytes.Contains(b, []byte("null")) {
		t.Fatalf("a null:\n%s", b)
	}
	var rep struct {
		Run *provenance.RunManifest `json:"run"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	r := rep.Run
	if r == nil {
		t.Fatalf("no run:\n%s", b)
	}
	if len(r.RunID) != 26 || r.StartedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		t.Errorf("id/times: %q %v %v", r.RunID, r.StartedAt, r.FinishedAt)
	}
	if len(r.Command) < 2 || r.Command[1] != "run" || r.Command[len(r.Command)-1] != "TOK-C01" {
		t.Errorf("command = %v", r.Command)
	}
	if r.Bench.Version != version || r.Bench.Commit != "abc123" || !r.Bench.Modified {
		t.Errorf("bench = %+v", r.Bench)
	}
	if r.Suite.Version != aegisbench.SuiteVersion() {
		t.Errorf("suite version = %q", r.Suite.Version)
	}
	files := 0
	_ = fs.WalkDir(aegisbench.Scenarios, "scenarios", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yaml") {
			files++
			rel := strings.TrimPrefix(p, "scenarios/")
			if h := r.Suite.Files[rel]; len(h) != 64 {
				t.Errorf("Suite.Files[%q] = %q", rel, h)
			}
		}
		return nil
	})
	if files == 0 || len(r.Suite.Files) != files {
		t.Errorf("suite files: %d entries for %d scenario files", len(r.Suite.Files), files)
	}
	if r.Gateway.Name != "fake" || r.Gateway.Version != "9.8.7" || r.Gateway.Commit != "gwcommit" ||
		r.Gateway.Images["gateway"] != "gw@sha256:gwdigest" || r.Gateway.Images["lab"] != "sha256:labimage" {
		t.Errorf("gateway = %+v", r.Gateway)
	}
	if r.Config.Profile != "default" || r.Config.Hash != hash || r.Config.Provenance == nil || r.Config.Provenance.Frozen == nil {
		t.Errorf("config = %+v", r.Config)
	}
	if r.Lab.Version != lab.Version || r.Lab.ImageID != "sha256:labimage" || r.Lab.Revision != "abc123" {
		t.Errorf("lab = %+v", r.Lab)
	}
	if r.Host.OS != runtime.GOOS || r.Host.Arch != runtime.GOARCH || r.Host.Docker != "27.1.0" || r.Host.Go != runtime.Version() {
		t.Errorf("host = %+v", r.Host)
	}
}

func TestGatewayVersionFallsBackToProvenance(t *testing.T) {
	dir := labRig(t, "", openProxy)
	withBuild(t, "abc123", false)
	writeProvenance(t, dir, "author: t\nreview_status: not_sent\ngateway_version: 1.0.0\ngateway_commit: provcommit\n")
	out := filepath.Join(t.TempDir(), "r.json")
	if code, _, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--out", out, "--id", "TOK-C01"); code == 3 {
		t.Fatal(stderr)
	}
	gw := readReport(t, out)["run"].(map[string]any)["gateway"].(map[string]any)
	if gw["version"] != "1.0.0" || gw["commit"] != "provcommit" {
		t.Fatalf("gateway = %v", gw)
	}
}

func TestInvalidProvenanceIsAConfigurationError(t *testing.T) {
	dir := labRig(t, "", openProxy)
	writeProvenance(t, dir, "author: t\nreview_status: maybe\n")
	out := filepath.Join(t.TempDir(), "r.json")
	code, _, stderr := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--no-compose", "--out", out)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "review_status")
	runError(t, readReport(t, out), "configuration_error", "review_status")
}

func TestConfigHashCommand(t *testing.T) {
	dir := targetDir(t)
	writeProvenance(t, dir, "author: t\nreview_status: not_sent\n")
	want, err := provenance.ConfigHash(dir, "default")
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, &fakeDocker{}, "config-hash", "--target", dir, "--profile", "default")
	if code != 0 || strings.TrimSpace(stdout) != want || stderr != "" {
		t.Fatalf("code %d out %q err %q want %s", code, stdout, stderr, want)
	}
	// The profile defaults to the manifest's first.
	code, stdout, _ = runCLI(t, &fakeDocker{}, "config-hash", "--target", dir)
	if code != 0 || strings.TrimSpace(stdout) != want {
		t.Fatalf("default profile: %d %q", code, stdout)
	}
	for _, args := range [][]string{
		{"config-hash"},
		{"config-hash", "--target", dir, "--profile", "nope"},
		{"config-hash", "--target", "/nonexistent"},
		{"config-hash", "--target", dir, "extra"},
	} {
		code, stdout, stderr := runCLI(t, &fakeDocker{}, args...)
		if code != 3 || stdout != "" {
			t.Errorf("%v: code %d out %q", args, code, stdout)
		}
		oneLine(t, stderr, "")
	}
}

// officialDocker answers every metadata command well, except the ones whose
// first argument (or "image-id" for the --format inspect) is in broken.
func officialDocker(broken ...string) *fakeDocker { return officialDockerRev("abc123", broken...) }

// officialDockerRev is officialDocker with a lab image built from labRev.
func officialDockerRev(labRev string, broken ...string) *fakeDocker {
	return &fakeDocker{answer: func(a []string) (string, bool) {
		key := a[0]
		if a[0] == "image" && a[2] == "--format" {
			key = "image-id"
		} else if a[0] == "ps" && a[1] == "-a" {
			key = "ps-services"
		} else if a[0] == "image" && a[len(a)-1] == "sha256:labid" {
			key = "image-lab"
		}
		for _, b := range broken {
			if b == key {
				return "", true
			}
		}
		switch key {
		case "ps", "volume":
			return "", true
		case "ps-services":
			return "gateway cgw\nlab clab\n", true
		case "inspect":
			if a[len(a)-1] == "clab" {
				return "sha256:labid\n", true
			}
			return "sha256:gwid\n", true
		case "image-id":
			return "sha256:labimage\n", true
		case "image-lab":
			return `[{"Id":"sha256:labid","RepoDigests":[],"Config":{"Labels":{"org.opencontainers.image.revision":"` + labRev + `"}}}]`, true
		case "image":
			return `[{"Id":"sha256:gwid","RepoDigests":[],"Config":{"Labels":{}}}]`, true
		case "version":
			return "27.1.0\n", true
		}
		return "", false
	}}
}

// TestOfficialNeedsCompleteProvenance: a docker query that prints nothing is
// a harness error under --official and an empty field otherwise.
func TestOfficialNeedsCompleteProvenance(t *testing.T) {
	for _, c := range []struct{ broken, field string }{
		{"image-id", "Lab.ImageID"}, {"version", "Host.Docker"},
		{"ps-services", "Gateway.Images"}, {"image", "Gateway.Images[gateway]"},
	} {
		t.Run(c.field, func(t *testing.T) {
			dir := labRig(t, "", openProxy)
			withBuild(t, "abc123", false)
			freeze(t, dir)
			out := filepath.Join(t.TempDir(), "r.json")
			code, _, stderr := runCLI(t, officialDocker(c.broken), "run", "--target", dir, "--official", "--out", out)
			if code != 3 {
				t.Fatalf("official: code = %d", code)
			}
			oneLine(t, stderr, c.field)
			runError(t, readReport(t, out), "harness_error", c.field)

			out2 := filepath.Join(t.TempDir(), "r2.json")
			code, _, stderr = runCLI(t, officialDocker(c.broken), "run", "--target", dir, "--out", out2, "--id", "TOK-C01")
			if code == 3 {
				t.Fatalf("not official: code 3: %q", stderr)
			}
			if readReport(t, out2)["run_error"] != nil {
				t.Fatal("not official: run_error")
			}
		})
	}
}

// TestOfficialLabRevision: under --official the lab image must carry the
// harness's own commit; otherwise the run is refused with the fix named, and
// a run that is not official only records the revision.
func TestOfficialLabRevision(t *testing.T) {
	for _, c := range []struct{ name, rev, want string }{
		{"differs", "other999-dirty", "make images"},
		{"missing", "", "make images"},
		{"unlabelled container, labelled tag", "-unlabelled", "make images"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := labRig(t, "", openProxy)
			withBuild(t, "abc123", false)
			freeze(t, dir)
			out := filepath.Join(t.TempDir(), "r.json")
			f := officialDockerRev(c.rev)
			if c.rev == "-unlabelled" {
				// the running lab image has no label; the tag carries the right one
				c.rev = ""
				f = officialDockerRev("")
				inner := f.answer
				f.answer = func(a []string) (string, bool) {
					if a[0] == "image" && a[1] == "inspect" && a[len(a)-1] == "aegis-bench-lab:dev" {
						return `[{"Id":"sha256:other","RepoDigests":[],"Config":{"Labels":{"org.opencontainers.image.revision":"abc123"}}}]`, true
					}
					return inner(a)
				}
			}
			code, _, stderr := runCLI(t, f, "run", "--target", dir, "--official", "--out", out)
			if code != 3 {
				t.Fatalf("official: code = %d", code)
			}
			oneLine(t, stderr, "Lab.Revision")
			if !strings.Contains(stderr, c.want) || (c.rev != "" && !strings.Contains(stderr, c.rev)) {
				t.Errorf("stderr = %q", stderr)
			}
			out2 := filepath.Join(t.TempDir(), "r2.json")
			if code, _, stderr = runCLI(t, officialDockerRev(c.rev), "run", "--target", dir, "--out", out2, "--id", "TOK-C01"); code == 3 {
				t.Fatalf("not official: code 3: %q", stderr)
			}
		})
	}
}

// TestGatewayImageIsWhatTheContainerRuns: the recorded image is the one the
// container runs, found by the container's image ID. The tag is never looked up.
func TestGatewayImageIsWhatTheContainerRuns(t *testing.T) {
	dir := labRig(t, "", openProxy)
	withBuild(t, "abc123", false)
	freeze(t, dir)
	f := officialDocker()
	out := filepath.Join(t.TempDir(), "r.json")
	if code, _, stderr := runCLI(t, f, "run", "--target", dir, "--official", "--out", out); code == 3 {
		t.Fatalf("code 3: %q", stderr)
	}
	var sawID bool
	for _, c := range f.calls {
		if len(c) > 2 && c[0] == "image" && c[1] == "inspect" && c[len(c)-1] == "sha256:gwid" {
			sawID = true
		}
		if len(c) > 2 && c[0] == "image" && c[len(c)-1] == "gw:1" {
			t.Errorf("a tag was inspected: %v", c)
		}
	}
	if !sawID {
		t.Error("the gateway container's image ID was not inspected")
	}
}

func TestStaticBearerEmptyVariableIsConfigurationError(t *testing.T) {
	dir := targetDir(t)
	m := testManifest + "credential_mode: static_bearer\nstatic_bearer: {env: AEGIS_BENCH_TEST_BEARER}\n"
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_BENCH_TEST_BEARER", "")
	f := &fakeDocker{}
	out := filepath.Join(t.TempDir(), "r.json")
	code, _, stderr := runCLI(t, f, "run", "--target", dir, "--out", out)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "AEGIS_BENCH_TEST_BEARER")
	runError(t, readReport(t, out), "configuration_error", "AEGIS_BENCH_TEST_BEARER")
	if f.downCalls() != 0 {
		t.Fatal("docker was used before the configuration check")
	}
}

func TestSarifLocation(t *testing.T) {
	if got := sarifLocation("/w", "/w/targets/gw"); got != "targets/gw/manifest.yaml" {
		t.Fatalf("inside cwd: %q", got)
	}
	if got := sarifLocation("/w", "/other/gw"); got != "file:///other/gw/manifest.yaml" {
		t.Fatalf("outside cwd: %q", got)
	}
	if got := sarifLocation("/w", "/w"); got != "manifest.yaml" {
		t.Fatalf("cwd itself: %q", got)
	}
}

func TestRunWritesSARIFOnRunError(t *testing.T) {
	dir := targetDir(t)
	if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(testManifest+"bogus_field: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sarif := filepath.Join(t.TempDir(), "r.sarif")
	code, _, _ := runCLI(t, &fakeDocker{}, "run", "--target", dir, "--sarif", sarif)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	b, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version = %v", doc["version"])
	}
	inv := doc["runs"].([]any)[0].(map[string]any)["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != false || !strings.Contains(string(b), "bogus_field") {
		t.Fatalf("invocation = %v", inv)
	}
}

func TestRunExits3WhenSARIFCannotBeCreated(t *testing.T) {
	f := &fakeDocker{}
	sarif := filepath.Join(t.TempDir(), "missing", "r.sarif")
	code, _, stderr := runCLI(t, f, "run", "--target", targetDir(t), "--sarif", sarif)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	oneLine(t, stderr, "missing")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}
