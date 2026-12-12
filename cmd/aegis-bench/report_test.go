// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeReport(t *testing.T, dir, name, suite string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	body := `{"schema":"aegis-bench.report/v1","run":{"run_id":"r","suite":{"version":"` + suite + `"}},"target":"gw","profile":"default","official":false,"results":[]}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReportCommand(t *testing.T) {
	dir := t.TempDir()
	a := writeReport(t, dir, "a.json", "0.7.0")
	var out, errb bytes.Buffer

	if code := run([]string{"report", a}, &out, &errb, nil); code != 0 || !strings.Contains(out.String(), "suite 0.7.0") {
		t.Errorf("terminal view: code %d, out %q, err %q", code, out.String(), errb.String())
	}

	html := filepath.Join(dir, "r.html")
	out.Reset()
	if code := run([]string{"report", "--html", html, a}, &out, &errb, nil); code != 0 {
		t.Fatalf("html: code %d, err %q", code, errb.String())
	}
	if b, err := os.ReadFile(html); err != nil || !strings.Contains(string(b), "<!DOCTYPE html>") {
		t.Errorf("html file: %v", err)
	}

	b := writeReport(t, dir, "b.json", "0.8.0")
	errb.Reset()
	if code := run([]string{"report", a, b}, &out, &errb, nil); code != 3 ||
		!strings.Contains(errb.String(), "0.7.0") || !strings.Contains(errb.String(), "0.8.0") {
		t.Errorf("mixed suites: code %d, err %q", code, errb.String())
	}
	if code := run([]string{"report"}, &out, &errb, nil); code != 3 {
		t.Errorf("no file: code %d", code)
	}

	noRun := filepath.Join(dir, "norun.json")
	os.WriteFile(noRun, []byte(`{"schema":"aegis-bench.report/v1","target":"gw","profile":"default","results":[]}`), 0o644)
	noVer := writeReport(t, dir, "nover.json", "")
	for _, f := range []string{noRun, noVer} {
		for _, args := range [][]string{{"report", f}, {"report", "--html", filepath.Join(dir, "x.html"), a, f}} {
			errb.Reset()
			if code := run(args, &out, &errb, nil); code != 3 || !strings.Contains(errb.String(), "has no suite version") || !strings.Contains(errb.String(), filepath.Base(f)) {
				t.Errorf("%v: code %d, err %q", args, code, errb.String())
			}
		}
	}
}
