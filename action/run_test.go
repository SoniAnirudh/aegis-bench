// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package action_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// env is one test's sandbox: an action path, a workspace and a stub binary.
type env struct {
	t         *testing.T
	action    string
	workspace string
	stub      string
	args      string // file the stub records its arguments to
	out       string // GITHUB_OUTPUT
	vars      map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, action: filepath.Join(dir, "act"), workspace: filepath.Join(dir, "ws"),
		stub: filepath.Join(dir, "stub.sh"), args: filepath.Join(dir, "args.txt"), out: filepath.Join(dir, "out.txt")}
	write(t, filepath.Join(e.action, "targets", "passthrough", "manifest.yaml"), "name: passthrough\n")
	if err := os.MkdirAll(e.workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, e.stub, "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$STUB_ARGS\"\n"+
		"[ -n \"$STUB_NOSARIF\" ] || echo '{}' > \"$AB_SARIF\"\nexit \"${STUB_CODE:-0}\"\n")
	if err := os.Chmod(e.stub, 0o755); err != nil {
		t.Fatal(err)
	}
	e.vars = map[string]string{
		"AB_ACTION_PATH": e.action, "AB_WORKSPACE": e.workspace, "AB_TARGET": "builtin:passthrough",
		"AB_PROFILE": "", "AB_ARGS": "", "AB_FAIL_ON_BREACH": "true", "AB_BIN": e.stub,
		"AB_SARIF": filepath.Join(dir, "r.sarif"), "AB_REPORT": filepath.Join(dir, "r.json"),
		"GITHUB_OUTPUT": e.out, "STUB_ARGS": e.args,
	}
	return e
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// run executes run.sh with the sandbox env and returns its exit status and output.
func (e *env) run(mode string, extra ...string) (int, string) {
	e.t.Helper()
	cmd := exec.Command("bash", "run.sh", mode)
	cmd.Args = append(cmd.Args, extra...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range e.vars {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, buf.String()
	case errors.As(err, &ee):
		return ee.ExitCode(), buf.String()
	default:
		e.t.Fatal(err)
		return -1, ""
	}
}

func (e *env) stubRan() bool {
	_, err := os.Stat(e.args)
	return err == nil
}

func TestResolveBuiltin(t *testing.T) {
	e := newEnv(t)
	code, out := e.run("resolve")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	want := filepath.Join(e.action, "targets", "passthrough")
	if strings.TrimSpace(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestResolveRejects(t *testing.T) {
	cases := []struct {
		name, target, fail, want string
	}{
		{"unknown builtin", "builtin:nope", "true", `unknown built-in target "nope"`},
		{"traversal", "builtin:../etc", "true", "unknown built-in target"},
		{"no manifest", "missing/dir", "true", "missing/dir"},
		{"bad fail-on-breach", "builtin:passthrough", "yes", "must be true or false"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.vars["AB_TARGET"], e.vars["AB_FAIL_ON_BREACH"] = c.target, c.fail
			code, out := e.run("run")
			if code != 2 {
				t.Fatalf("exit %d, want 2: %s", code, out)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("output %q lacks %q", out, c.want)
			}
			if e.stubRan() {
				t.Fatal("stub ran")
			}
		})
	}
}

func TestResolvePathWithSpaces(t *testing.T) {
	e := newEnv(t)
	write(t, filepath.Join(e.workspace, "my targets", "gw", "manifest.yaml"), "name: gw\n")
	e.vars["AB_TARGET"] = "my targets/gw"
	e.vars["AB_PROFILE"] = "quick"
	if code, out := e.run("run"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	b, err := os.ReadFile(e.args)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	want := []string{"run", "--target", filepath.Join(e.workspace, "my targets", "gw"), "--profile", "quick",
		"--sarif", e.vars["AB_SARIF"], "--out", e.vars["AB_REPORT"]}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("args\n got %q\nwant %q", got, want)
	}
}

func TestRunWritesExitCodeOutput(t *testing.T) {
	e := newEnv(t)
	e.vars["STUB_CODE"] = "1"
	e.vars["AB_ARGS"] = "--seed 7"
	if code, out := e.run("run"); code != 0 {
		t.Fatalf("run exited %d: %s", code, out)
	}
	b, _ := os.ReadFile(e.out)
	if !strings.Contains(string(b), "exit-code=1\n") {
		t.Fatalf("GITHUB_OUTPUT = %q", b)
	}
	a, _ := os.ReadFile(e.args)
	if !strings.HasSuffix(string(a), "--seed\n7\n") {
		t.Fatalf("extra args not passed: %q", a)
	}
}

func TestDecideTable(t *testing.T) {
	// code -> exit status when fail-on-breach is true / false
	rows := []struct{ code, onTrue, onFalse int }{
		{0, 0, 0}, {1, 1, 0}, {2, 1, 0}, {3, 1, 1}, {7, 1, 1},
	}
	for _, r := range rows {
		for _, fob := range []string{"true", "false"} {
			t.Run(fmt.Sprintf("code%d_%s", r.code, fob), func(t *testing.T) {
				e := newEnv(t)
				e.vars["AB_FAIL_ON_BREACH"] = fob
				want := r.onTrue
				if fob == "false" {
					want = r.onFalse
				}
				got, out := e.run("decide", fmt.Sprint(r.code))
				if got != want {
					t.Fatalf("exit %d, want %d: %s", got, want, out)
				}
				if strings.Count(strings.TrimSpace(out), "\n") != 0 || strings.TrimSpace(out) == "" {
					t.Fatalf("want one line, got %q", out)
				}
			})
		}
	}
}

// R10: a copy of the repo without .git labels images "unknown", not "-dirty".
func TestMakeRevisionWithoutGit(t *testing.T) {
	dir := t.TempDir()
	mk, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "Makefile"), string(mk))
	write(t, filepath.Join(dir, "cmd", "aegis-bench", "main.go"), "const version = \"0.0.0\"\n")
	cmd := exec.Command("make", "-n", "-C", dir, "images")
	cmd.Env = append(os.Environ(), "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir), "GIT_DIR="+filepath.Join(dir, "nogit"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "revision=unknown ") || strings.Contains(string(out), "dirty") {
		t.Fatalf("got %s", out)
	}
}

func TestRunRemovesStaleOutputs(t *testing.T) {
	e := newEnv(t)
	e.vars["STUB_NOSARIF"] = "1"
	write(t, e.vars["AB_SARIF"], "stale")
	write(t, e.vars["AB_REPORT"], "stale")
	if code, out := e.run("run"); code != 0 {
		t.Fatalf("run exited %d: %s", code, out)
	}
	for _, k := range []string{"AB_SARIF", "AB_REPORT"} {
		if _, err := os.Stat(e.vars[k]); err == nil {
			t.Errorf("%s from an earlier step was left in place", k)
		}
	}
}

// build runs run.sh build with a fake go on PATH that records its arguments.
func buildArgs(t *testing.T, ref string) string {
	t.Helper()
	e := newEnv(t)
	bin := filepath.Join(filepath.Dir(e.action), "bin")
	rec := filepath.Join(filepath.Dir(e.action), "go-args.txt")
	write(t, filepath.Join(bin, "go"), "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \""+rec+"\"\n")
	if err := os.Chmod(filepath.Join(bin, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.vars["PATH"] = bin + ":" + os.Getenv("PATH")
	e.vars["GITHUB_ACTION_REF"] = ref
	if code, out := e.run("build"); code != 0 {
		t.Fatalf("build exited %d: %s", code, out)
	}
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildSetsVersionAtReleaseTag(t *testing.T) {
	got := buildArgs(t, "v0.1.0")
	if !strings.Contains(got, "-ldflags\n-X main.version=0.1.0\n") {
		t.Fatalf("go args = %q", got)
	}
}

func TestBuildKeepsDefaultVersionElsewhere(t *testing.T) {
	for _, ref := range []string{"main", "v0.1", "v0.1.0-rc1", "v0.1.0.1", "release/v1.2.3", ""} {
		if got := buildArgs(t, ref); strings.Contains(got, "ldflags") {
			t.Errorf("ref %q: go args = %q", ref, got)
		}
	}
}
