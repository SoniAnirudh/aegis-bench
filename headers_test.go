// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package aegisbench

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const spdxLine = "// SPDX-License-Identifier: Apache-2.0"

// TestGoFilesHaveLicenseHeader checks that every Go file starts with a
// copyright line followed by the SPDX licence line.
func TestGoFilesHaveLicenseHeader(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.SplitN(string(data), "\n", 3)
		if len(lines) < 3 || !strings.HasPrefix(lines[0], "// Copyright ") || lines[1] != spdxLine {
			t.Errorf("%s: the first two lines must be a copyright line and %q", path, spdxLine)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
