// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e runs the built aegis-bench binary against every target that has
// an expected.yaml and compares the verdicts. It needs Docker and the images
// from `make images`.
package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestTargets(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "aegis-bench")
	build := exec.Command("go", "build", "-o", bin, "./cmd/aegis-bench")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	dirs, err := targetDirs(root, os.Getenv("AEGIS_BENCH_E2E_TARGET_DIRS"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) == 0 {
		t.Fatal("no targets/*/expected.yaml found")
	}
	for _, dir := range dirs {
		f := filepath.Join(dir, "expected.yaml")
		name := filepath.Base(dir)
		if only := os.Getenv("AEGIS_BENCH_E2E_TARGETS"); only != "" && !listed(only, name) {
			t.Logf("skipping %s: not in AEGIS_BENCH_E2E_TARGETS", name)
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var expected map[string]map[string]string // profile -> scenario id -> verdict
		if err := yaml.Unmarshal(data, &expected); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for profile, want := range expected {
			t.Run(name+"/"+profile, func(t *testing.T) {
				runTarget(t, bin, root, dir, profile, want)
			})
		}
	}
}

func listed(list, name string) bool {
	for _, n := range strings.Split(list, ",") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}

func runTarget(t *testing.T, bin, root, dir, profile string, want map[string]string) {
	// A failed run must not leave containers behind.
	t.Cleanup(func() {
		exec.Command("docker", "compose", "-p", "aegis-bench", "down", "-v", "--remove-orphans").Run()
	})

	outFile := filepath.Join(t.TempDir(), "report.json")
	cmd := exec.Command(bin, "run", "--target", dir, "--profile", profile, "--out", outFile)
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	t.Logf("stdout:\n%s", stdout.String())
	t.Logf("stderr:\n%s", stderr.String())
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running %s: %v", bin, err)
	}

	wantCode := 0
	for _, v := range want {
		if v == "breached" {
			wantCode = 1
		}
	}
	if code != wantCode {
		t.Errorf("exit status = %d, want %d", code, wantCode)
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Results []struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rep.Results {
		got[r.ID] = r.Verdict
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verdicts = %v, want %v", got, want)
	}
}
