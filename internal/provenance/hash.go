// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

// ReviewFile is the reviewer's notes in a profile directory. Like
// PROVENANCE.yaml it is not part of the configuration hash.
const ReviewFile = "REVIEW.md"

// ConfigHash returns "sha256:<hex>" over the configuration a profile runs
// with: every regular file under <targetDir>/<profile>/ except PROVENANCE.yaml
// and REVIEW.md, plus the target's manifest.yaml, compose.yaml and approver
// adapter. expected.yaml is not covered. The digest is over the sorted lines
// "<path relative to the target>\x00<sha256 hex>\n". A symlink or any other
// file that is not a regular file is refused.
func ConfigHash(targetDir, profile string) (string, error) {
	if profile == "" || profile != filepath.Base(profile) || profile == "." || profile == ".." {
		return "", fmt.Errorf("profile %q is not a directory name", profile)
	}
	m, err := target.Load(targetDir)
	if err != nil {
		return "", err
	}
	files := []string{"manifest.yaml", "compose.yaml"}
	if m.Approval != nil {
		adapter := filepath.Clean(m.Approval.Adapter)
		if filepath.IsAbs(adapter) || adapter == ".." || strings.HasPrefix(adapter, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("approval adapter %q is outside the target directory", m.Approval.Adapter)
		}
		files = append(files, adapter)
	}
	profDir := filepath.Join(targetDir, profile)
	fi, err := os.Lstat(profDir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", profDir)
	}
	err = filepath.WalkDir(profDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(targetDir, p)
		if rerr != nil {
			return rerr
		}
		if d.IsDir() {
			return nil
		}
		if filepath.Dir(rel) == profile && (d.Name() == FileName || d.Name() == ReviewFile) {
			return nil
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return "", err
	}

	lines := make([]string, 0, len(files))
	seen := map[string]bool{}
	for _, rel := range files {
		rel = filepath.ToSlash(rel)
		if seen[rel] {
			continue
		}
		seen[rel] = true
		sum, err := hashRegular(filepath.Join(targetDir, filepath.FromSlash(rel)))
		if err != nil {
			return "", err
		}
		lines = append(lines, rel+"\x00"+sum+"\n")
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		io.WriteString(h, l)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// hashRegular returns the SHA-256 (hex) of a regular file and refuses
// anything else, a symlink included.
func hashRegular(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file (symlinks and special files are refused)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
