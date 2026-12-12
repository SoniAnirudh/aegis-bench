// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package aegisbench embeds the benchmark's scenario suite and the lab's Compose file.
package aegisbench

import (
	"embed"
	"strings"
)

// Scenarios holds every scenario YAML file and the suite VERSION file.
//
//go:embed scenarios
var Scenarios embed.FS

// LabCompose is lab/compose.yaml: the lab services, images only, no relative
// paths, so it can be written to a temporary directory and run from there.
//
//go:embed lab/compose.yaml
var LabCompose []byte

// SuiteVersion returns the semver of the scenario suite. Bump scenarios/VERSION
// whenever a scenario is added or changed.
func SuiteVersion() string {
	b, err := Scenarios.ReadFile("scenarios/VERSION")
	if err != nil {
		return "0.0.0"
	}
	return strings.TrimSpace(string(b))
}
