// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// The release build sets the version with -ldflags "-X main.version=<v>".
func TestVersionSetByLinker(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "aegis-bench")
	build := exec.Command("go", "build", "-ldflags", "-X main.version=9.9.9-test", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if got, want := string(out), "aegis-bench 9.9.9-test\n"; got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
}
