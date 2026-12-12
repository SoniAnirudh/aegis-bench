// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package provenance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProvenanceLoad(t *testing.T) {
	dir := t.TempDir()
	good := "author: aegis-bench project\nsource: aegis-bench project\nreview_status: not_sent\n"
	writeFile(t, filepath.Join(dir, "PROVENANCE.yaml"), good+
		"documentation: [https://example.test/docs]\nreviewed_by: [\"Ada, 2026-01-02\"]\nnotes: free text\nfrozen:\n  at: 2026-02-03\n  config_hash: sha256:abc\n")
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Author != "aegis-bench project" || p.ReviewStatus != "not_sent" || p.Notes != "free text" ||
		len(p.Documentation) != 1 || len(p.ReviewedBy) != 1 ||
		p.Frozen == nil || p.Frozen.At != "2026-02-03" || p.Frozen.ConfigHash != "sha256:abc" {
		t.Fatalf("%+v", p)
	}

	cases := map[string]string{
		"unknown status":      "author: a\nreview_status: maybe\n",
		"empty status":        "author: a\n",
		"frozen no hash":      good + "frozen:\n  at: 2026-02-03\n",
		"unknown field":       good + "bogus: 1\n",
		"status not a scalar": "author: a\nreview_status: [sent]\n",
	}
	for name, body := range cases {
		writeFile(t, filepath.Join(dir, "PROVENANCE.yaml"), body)
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	empty := t.TempDir()
	_, err = Load(empty)
	if err == nil || !strings.Contains(err.Error(), "PROVENANCE.yaml") {
		t.Fatalf("missing file: %v", err)
	}
}

func TestRunIDFormat(t *testing.T) {
	re := regexp.MustCompile(`^[a-z2-7]{26}$`)
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, err := NewRunID()
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(id) {
			t.Fatalf("bad id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate %q", id)
		}
		seen[id] = true
	}
}

// TestShippedProvenanceLoads: the files the repository ships are valid.
func TestShippedProvenanceLoads(t *testing.T) {
	dir := "../../targets/passthrough/default"
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Author != "aegis-bench project" || p.ReviewStatus != "not_sent" {
		t.Errorf("%s: %+v", dir, p)
	}
}

// Every PROVENANCE.yaml under targets/ must load and, if frozen, match its hash.
func TestShippedProvenanceFrozenHashesMatch(t *testing.T) {
	files, err := filepath.Glob("../../targets/*/*/" + FileName)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no PROVENANCE.yaml found under targets/*/*/")
	}
	for _, f := range files {
		profDir := filepath.Dir(f)
		targetDir := filepath.Dir(profDir)
		profile := filepath.Base(profDir)
		t.Run(filepath.Base(targetDir)+"/"+profile, func(t *testing.T) {
			p, err := Load(profDir)
			if err != nil {
				t.Fatal(err)
			}
			if p.Frozen == nil {
				return
			}
			got, err := ConfigHash(targetDir, profile)
			if err != nil {
				t.Fatal(err)
			}
			if got != p.Frozen.ConfigHash {
				t.Errorf("frozen hash %s, computed %s: the profile changed after the freeze", p.Frozen.ConfigHash, got)
			}
		})
	}
}
