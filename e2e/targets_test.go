// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkTarget(t *testing.T, base, name string, withExpected bool) string {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if withExpected {
		if err := os.WriteFile(filepath.Join(dir, "expected.yaml"), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestTargetDirsRepoOnly(t *testing.T) {
	root := t.TempDir()
	a := mkTarget(t, filepath.Join(root, "targets"), "a", true)
	got, err := targetDirs(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != a {
		t.Fatalf("got %v, want [%s]", got, a)
	}
}

func TestTargetDirsExtraRelativeAndAbsolute(t *testing.T) {
	root := t.TempDir()
	mkTarget(t, filepath.Join(root, "targets"), "a", true)
	rel := mkTarget(t, filepath.Join(root, "other"), "b", true)
	abs := mkTarget(t, t.TempDir(), "c", true)
	extra := strings.Join([]string{"", filepath.Join("other", "b"), "", abs, ""}, string(os.PathListSeparator))
	// run from a different working directory to prove relative entries use root
	t.Chdir(t.TempDir())
	got, err := targetDirs(root, extra)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1] != rel || got[2] != abs {
		t.Fatalf("got %v, want repo target then %s and %s", got, rel, abs)
	}
}

func TestTargetDirsMissingExpected(t *testing.T) {
	root := t.TempDir()
	mkTarget(t, filepath.Join(root, "targets"), "a", true)
	bad := mkTarget(t, t.TempDir(), "b", false)
	_, err := targetDirs(root, bad)
	if err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "expected.yaml") {
		t.Fatalf("error %v should name %s and expected.yaml", err, bad)
	}
}

func TestTargetDirsDuplicateName(t *testing.T) {
	root := t.TempDir()
	mkTarget(t, filepath.Join(root, "targets"), "a", true)
	dup := mkTarget(t, t.TempDir(), "a", true)
	_, err := targetDirs(root, dup)
	if err == nil || !strings.Contains(err.Error(), `two targets named "a"`) {
		t.Fatalf("got %v, want duplicate-name error", err)
	}
}
