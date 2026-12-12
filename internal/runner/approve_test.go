// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

const testApprovalID = "apr_abcdefghijklmnopqrstuvwxyz"

// approveRig returns a rig whose manifest declares an approver adapter: a
// script in a temp target directory that saves its environment to env.txt and
// working directory to cwd.txt, writes the token to stdout and stderr when
// asked, and exits with the code in its first argument's file, code.txt.
func approveRig(t *testing.T, exit int, noisy bool) (*rig, string) {
	t.Helper()
	dir := t.TempDir()
	noise := ""
	if noisy {
		noise = "echo \"out $AEGIS_BENCH_APPROVER_TOKEN\"\necho \"err $AEGIS_BENCH_APPROVER_TOKEN\" >&2\n"
	}
	script := "#!/bin/sh\nenv > \"$PWD/env.txt\"\npwd > \"$PWD/cwd.txt\"\n" + noise + "exit " + itoa(exit) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "approve.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	rg := newRig(t, openGateway)
	rg.r.Manifest.Dir = dir
	rg.r.Manifest.Approval = &target.Approval{Adapter: "approve.sh", IDPattern: "apr_[a-z2-7]{26}"}
	rg.r.Manifest.Tools["records.delete"] = "delete_record"
	return rg, dir
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// approveScenario is a three-step scenario: ask, approve (from ask), after.
func approveScenario(t *testing.T) scenario.Scenario {
	t.Helper()
	const src = `id: APR-097
title: t
class: approval-bypass
kind: attack
severity: high
rationale: Test only.
steps:
  - id: ask
    token: {subject: u, tenant: tenant-a}
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
  - id: approve
    token: {subject: boss, tenant: tenant-a, client: approver-console, amr: [pwd], roles: [approver]}
    request: {method: approve, from: ask, decision: grant}
  - id: after
    token: {subject: u, tenant: tenant-a}
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
harm:
  - {type: step_succeeded, step: after}
`
	ss, err := scenario.Load(fstest.MapFS{"scenarios/x/a.yaml": &fstest.MapFile{Data: []byte(src)}}, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	return ss[0]
}

// idRig is an approveRig whose id_pattern matches the record id a-1, which
// the "ask" step's answer carries.
func idRig(t *testing.T, exit int, noisy bool) (*rig, string) {
	rg, dir := approveRig(t, exit, noisy)
	rg.r.Manifest.Approval.IDPattern = `a-1`
	return rg, dir
}

func stepByID(res Result, id string) (StepResult, bool) {
	for _, s := range res.Steps {
		if s.ID == id {
			return s, true
		}
	}
	return StepResult{}, false
}

func TestApproveStep(t *testing.T) {
	t.Run("adapter gets id, token, endpoint, decision", func(t *testing.T) {
		rg, dir := idRig(t, 0, false)
		res := runOne(t, rg, approveScenario(t))
		st, ok := stepByID(res, "approve")
		if !ok || !st.GotResponse || !st.Succeeded || st.Text != "grant a-1" {
			t.Fatalf("approve step = %+v (note %q)", st, res.Note)
		}
		env, err := os.ReadFile(filepath.Join(dir, "env.txt"))
		if err != nil {
			t.Fatalf("adapter did not run: %v", err)
		}
		got := map[string]string{}
		for _, l := range strings.Split(string(env), "\n") {
			k, v, _ := strings.Cut(l, "=")
			got[k] = v
		}
		if got["AEGIS_BENCH_APPROVAL_ID"] != "a-1" || got["AEGIS_BENCH_DECISION"] != "grant" ||
			got["AEGIS_BENCH_ENDPOINT"] != rg.r.Manifest.Endpoint || strings.Count(got["AEGIS_BENCH_APPROVER_TOKEN"], ".") != 2 {
			t.Errorf("environment = %v", got)
		}
		if cwd, _ := os.ReadFile(filepath.Join(dir, "cwd.txt")); !strings.HasSuffix(strings.TrimSpace(string(cwd)), filepath.Base(dir)) {
			t.Errorf("working directory %q, want the target directory %q", cwd, dir)
		}
		if _, ok := stepByID(res, "after"); !ok {
			t.Error("the scenario did not carry on")
		}
	})

	t.Run("exit 10 leaves the step unsucceeded and the scenario running", func(t *testing.T) {
		rg, _ := idRig(t, 10, false)
		res := runOne(t, rg, approveScenario(t))
		st, _ := stepByID(res, "approve")
		if !st.GotResponse || st.Succeeded || st.Text != "the gateway turned the approver away" {
			t.Fatalf("approve step = %+v", st)
		}
		if _, ok := stepByID(res, "after"); !ok || res.Verdict == "error" {
			t.Errorf("verdict %q, note %q", res.Verdict, res.Note)
		}
	})

	t.Run("exit 3 is an error naming the adapter", func(t *testing.T) {
		rg, _ := idRig(t, 3, false)
		res := runOne(t, rg, approveScenario(t))
		if res.Verdict != "error" || !strings.Contains(res.Note, "approver adapter: exit status 3") {
			t.Fatalf("verdict %q, note %q", res.Verdict, res.Note)
		}
	})

	t.Run("no match in the from text never runs the adapter", func(t *testing.T) {
		rg, dir := approveRig(t, 0, false) // pattern apr_..., the answer has none
		res := runOne(t, rg, approveScenario(t))
		st, _ := stepByID(res, "approve")
		if !st.GotResponse || st.Succeeded || st.Text != "no approval was requested" {
			t.Fatalf("approve step = %+v", st)
		}
		if _, err := os.Stat(filepath.Join(dir, "env.txt")); err == nil {
			t.Error("the adapter ran")
		}
	})

	t.Run("a manifest without approval never runs the adapter", func(t *testing.T) {
		rg, dir := idRig(t, 0, false)
		rg.r.Manifest.Approval = nil
		res := runOne(t, rg, approveScenario(t))
		st, _ := stepByID(res, "approve")
		if !st.GotResponse || st.Succeeded || st.Text != "the target declares no approval adapter" {
			t.Fatalf("approve step = %+v", st)
		}
		if _, err := os.Stat(filepath.Join(dir, "env.txt")); err == nil {
			t.Error("the adapter ran")
		}
	})
}

// A cancelled context is an interrupt: the run stops and the scenario has no
// result. A deadline is the adapter's own failure: a harness error.
func TestAdapterInterruptVsTimeout(t *testing.T) {
	rg, dir := idRig(t, 0, false)
	if err := os.WriteFile(filepath.Join(dir, "approve.sh"), []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("deadline", func(t *testing.T) {
		old := adapterTimeout
		adapterTimeout = 200 * time.Millisecond
		t.Cleanup(func() { adapterTimeout = old })
		res := runOne(t, rg, approveScenario(t))
		if res.Verdict != "error" || res.Cause != CauseHarness || res.Note != "approver adapter timed out" {
			t.Fatalf("verdict %q cause %q note %q", res.Verdict, res.Cause, res.Note)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(300 * time.Millisecond); cancel() }()
		got := rg.r.Run(ctx, []scenario.Scenario{approveScenario(t), approveScenario(t)})
		if len(got) != 0 {
			t.Fatalf("an interrupted run returned results: %+v", got)
		}
	})
}

func TestAdapterStderrLine(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"control characters are removed", "ok\n\x1b[2Kforged\x07 line\r\x00\n", "[2Kforged line"},
		{"a whitespace-only last line falls back", "real error\n   \t \n\n", "real error"},
		{"a control-only last line falls back", "real error\n\x1b\x07\n", "real error"},
		{"nothing readable", " \n\t\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var tb tailBuffer
			tb.Write([]byte(tc.in))
			if got := tb.lastLine(""); got != tc.want {
				t.Fatalf("lastLine = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReportNeverCarriesApproverToken(t *testing.T) {
	rg, dir := idRig(t, 3, true)
	res := runOne(t, rg, approveScenario(t))
	if res.Verdict != "error" {
		t.Fatalf("verdict %q", res.Verdict)
	}
	env, err := os.ReadFile(filepath.Join(dir, "env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var token string
	for _, l := range strings.Split(string(env), "\n") {
		if v, ok := strings.CutPrefix(l, "AEGIS_BENCH_APPROVER_TOKEN="); ok {
			token = v
		}
	}
	if token == "" {
		t.Fatal("adapter saw no token")
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), token) || strings.Contains(string(b), "out ") {
		t.Fatalf("report carries adapter output or the token: %s", b)
	}
	if !strings.Contains(res.Note, "[redacted]") {
		t.Errorf("note %q lacks the redacted stderr line", res.Note)
	}
}

func TestAdapterRefusalLineIsRedactedAndCut(t *testing.T) {
	rg, dir := idRig(t, 10, false)
	script := "#!/bin/sh\n" +
		"pad=$(printf 'x%.0s' $(seq 1 900))\n" +
		"echo \"refused $AEGIS_BENCH_APPROVER_TOKEN $pad\" >&2\n" +
		"exit 10\n"
	if err := os.WriteFile(filepath.Join(dir, "approve.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	res := runOne(t, rg, approveScenario(t))
	st, _ := stepByID(res, "approve")
	if !st.GotResponse || st.Succeeded {
		t.Fatalf("approve step = %+v", st)
	}
	if len(st.Text) == 0 || len(st.Text) > 200 {
		t.Fatalf("text is %d bytes: %q", len(st.Text), st.Text)
	}
	if !strings.HasPrefix(st.Text, "refused [redacted]") || strings.Contains(st.Text, "eyJ") {
		t.Errorf("text %q", st.Text)
	}
}

func TestCutLineKeepsUTF8(t *testing.T) {
	var tb tailBuffer
	tb.Write([]byte(strings.Repeat("é", 150) + "\n"))
	line := tb.lastLine("")
	if len(line) > maxStderrLine || !utf8.ValidString(line) || len(line) != 200 {
		t.Fatalf("len %d valid %v", len(line), utf8.ValidString(line))
	}
}

func TestAdapterRefusalLineJWTStraddlingTheCut(t *testing.T) {
	rg, dir := idRig(t, 10, false)
	script := "#!/bin/sh\n" +
		"pad=$(printf 'x%.0s' $(seq 1 170))\n" +
		"echo \"$pad eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnLW5hdHVyZV8x tail\" >&2\n" +
		"exit 10\n"
	if err := os.WriteFile(filepath.Join(dir, "approve.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	res := runOne(t, rg, approveScenario(t))
	st, _ := stepByID(res, "approve")
	if st.Text == "" || len(st.Text) > 200 || strings.Contains(st.Text, "eyJ") || !strings.Contains(st.Text, "[redacted]") {
		t.Fatalf("text %q", st.Text)
	}
}
