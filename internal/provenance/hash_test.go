// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package provenance

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const hashManifest = "name: t\nendpoint: http://127.0.0.1:1/mcp\naudience: a\nprofiles: [hardened]\ntools:\n  records.read: r\napproval: {adapter: approve.sh, id_pattern: 'x'}\n"

func hashTarget(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "manifest.yaml"), hashManifest)
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services: {}\n")
	writeFile(t, filepath.Join(dir, "approve.sh"), "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(dir, "approve.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "expected.yaml"), "a: 1\n")
	writeFile(t, filepath.Join(dir, "hardened", "gateway.yaml"), "x: 1\n")
	writeFile(t, filepath.Join(dir, "hardened", "policy", "p.rego"), "package p\n")
	writeFile(t, filepath.Join(dir, "hardened", "PROVENANCE.yaml"), "author: a\n")
	writeFile(t, filepath.Join(dir, "hardened", "REVIEW.md"), "ok\n")
	return dir
}

func mustHash(t *testing.T, dir string) string {
	t.Helper()
	h, err := ConfigHash(dir, "hardened")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestConfigHash(t *testing.T) {
	dir := hashTarget(t)
	base := mustHash(t, dir)
	if len(base) != len("sha256:")+64 || base[:7] != "sha256:" {
		t.Fatalf("format %q", base)
	}

	// stable across modification time and a rewrite with the same bytes
	old := time.Now().Add(-48 * time.Hour)
	for _, f := range []string{"manifest.yaml", "hardened/gateway.yaml"} {
		if err := os.Chtimes(filepath.Join(dir, f), old, old); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "hardened", "policy", "p.rego"), "package p\n")
	if got := mustHash(t, dir); got != base {
		t.Fatal("hash depends on mtime")
	}

	// ignored files
	writeFile(t, filepath.Join(dir, "hardened", "PROVENANCE.yaml"), "author: changed\n")
	writeFile(t, filepath.Join(dir, "hardened", "REVIEW.md"), "changed\n")
	writeFile(t, filepath.Join(dir, "expected.yaml"), "a: 2\n")
	if got := mustHash(t, dir); got != base {
		t.Fatal("PROVENANCE.yaml, REVIEW.md or expected.yaml changed the hash")
	}

	// one byte in each covered file
	for _, f := range []string{"manifest.yaml", "compose.yaml", "approve.sh", "hardened/gateway.yaml", "hardened/policy/p.rego"} {
		p := filepath.Join(dir, f)
		orig, _ := os.ReadFile(p)
		writeFile(t, p, string(orig)+" ")
		if mustHash(t, dir) == base {
			t.Errorf("a byte in %s did not change the hash", f)
		}
		writeFile(t, p, string(orig))
	}
	if mustHash(t, dir) != base {
		t.Fatal("restoring did not restore the hash")
	}

	// an added file
	writeFile(t, filepath.Join(dir, "hardened", "extra.txt"), "x")
	if mustHash(t, dir) == base {
		t.Fatal("an added file did not change the hash")
	}
}

func TestConfigHashIsOverPathsToo(t *testing.T) {
	a, b := hashTarget(t), hashTarget(t)
	if err := os.Rename(filepath.Join(b, "hardened", "gateway.yaml"), filepath.Join(b, "hardened", "renamed.yaml")); err != nil {
		t.Fatal(err)
	}
	if mustHash(t, a) == mustHash(t, b) {
		t.Fatal("renaming a file did not change the hash")
	}
}

func TestConfigHashRefusesSymlink(t *testing.T) {
	dir := hashTarget(t)
	if err := os.Symlink(filepath.Join(dir, "compose.yaml"), filepath.Join(dir, "hardened", "link.yaml")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := ConfigHash(dir, "hardened"); err == nil {
		t.Fatal("symlink in the profile accepted")
	}
	os.Remove(filepath.Join(dir, "hardened", "link.yaml"))

	if err := os.Remove(filepath.Join(dir, "approve.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "compose.yaml"), filepath.Join(dir, "approve.sh")); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigHash(dir, "hardened"); err == nil {
		t.Fatal("symlinked adapter accepted")
	}
}

func TestConfigHashErrors(t *testing.T) {
	dir := hashTarget(t)
	if _, err := ConfigHash(dir, "nope"); err == nil {
		t.Error("missing profile directory accepted")
	}
	if _, err := ConfigHash(dir, "../hardened"); err == nil {
		t.Error("profile with a path separator accepted")
	}
	if _, err := ConfigHash(t.TempDir(), "hardened"); err == nil {
		t.Error("target without a manifest accepted")
	}
}
