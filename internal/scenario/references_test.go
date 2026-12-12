// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"os"
	"regexp"
	"strings"
	"testing"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
)

// slug is the GitHub heading anchor: lowercase, spaces to hyphens, punctuation dropped.
func slug(h string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(h)) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TestReferencesStandAlone: a reference to docs/threat-model.md names a real
// heading, and every quoted span in it appears verbatim in that file.
func TestReferencesStandAlone(t *testing.T) {
	ss, err := Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	anchors := map[string]bool{}
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "#") {
			anchors[slug(strings.TrimLeft(line, "# "))] = true
		}
	}
	anchorRe := regexp.MustCompile(`docs/threat-model\.md#([a-z0-9-]+)`)
	quoteRe := regexp.MustCompile(`"([^"]+)"`)
	cited := 0
	for _, s := range ss {
		for _, ref := range s.References {
			m := anchorRe.FindStringSubmatch(ref)
			if m == nil {
				continue
			}
			cited++
			if !anchors[m[1]] {
				t.Errorf("%s: no heading for anchor #%s", s.File, m[1])
			}
			for _, q := range quoteRe.FindAllStringSubmatch(ref, -1) {
				if !strings.Contains(doc, q[1]) {
					t.Errorf("%s: quoted span not in docs/threat-model.md: %q", s.File, q[1])
				}
			}
		}
	}
	if cited == 0 {
		t.Fatal("no scenario cites docs/threat-model.md")
	}
}
