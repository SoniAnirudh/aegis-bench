// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package aegisbench

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var mdLink = regexp.MustCompile(`\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)

// TestMarkdownLinksResolve checks that every relative link in the public
// Markdown files names a file or folder that exists.
func TestMarkdownLinksResolve(t *testing.T) {
	files := []string{"README.md", "SECURITY.md", "CONTRIBUTING.md"}
	for _, pattern := range []string{"docs/*.md", "targets/*/default/REVIEW.md"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		for _, m := range mdLink.FindAllStringSubmatch(string(data), -1) {
			link := m[1]
			if strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "mailto:") {
				continue
			}
			if i := strings.IndexAny(link, "#?"); i >= 0 {
				link = link[:i]
			}
			if link == "" {
				continue
			}
			target := filepath.Join(filepath.Dir(f), link)
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: link %q does not resolve (%s)", f, m[1], target)
			}
		}
	}
}
