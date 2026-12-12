// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
)

// targetDirs returns the target directories to check: every
// <root>/targets/*/expected.yaml in the repo, plus the directories listed in
// extra (separated by os.PathListSeparator; empty entries are ignored).
// A relative extra entry is resolved against root. Every extra directory must
// hold an expected.yaml, and two targets may not share a name.
func targetDirs(root, extra string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(root, "targets", "*", "expected.yaml"))
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, f := range files {
		dirs = append(dirs, filepath.Dir(f))
	}
	for _, d := range filepath.SplitList(extra) {
		if d == "" {
			continue
		}
		if !filepath.IsAbs(d) {
			d = filepath.Join(root, d)
		}
		d = filepath.Clean(d)
		if _, err := os.Stat(filepath.Join(d, "expected.yaml")); err != nil {
			return nil, fmt.Errorf("target directory %s: no expected.yaml: %w", d, err)
		}
		dirs = append(dirs, d)
	}
	seen := map[string]string{}
	for _, d := range dirs {
		name := filepath.Base(d)
		if prev, ok := seen[name]; ok {
			return nil, fmt.Errorf("two targets named %q: %s and %s", name, prev, d)
		}
		seen[name] = d
	}
	return dirs, nil
}
