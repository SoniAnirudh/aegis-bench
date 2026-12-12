// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package provenance records where a configuration under test came from, when
// it was frozen, and what one run of the benchmark was made of. A frozen
// configuration is the one a published result may name: its hash proves the
// files were not changed after the freeze.
package provenance

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// FileName is the provenance file in a profile directory.
const FileName = "PROVENANCE.yaml"

// The review statuses a provenance file may carry.
var reviewStatuses = []string{"not_sent", "sent", "answered", "no_answer"}

// Freeze says when a configuration was frozen and the hash it was frozen at.
type Freeze struct {
	At         string `yaml:"at" json:"at"`
	ConfigHash string `yaml:"config_hash" json:"config_hash"`
}

// Provenance is <target>/<profile>/PROVENANCE.yaml.
type Provenance struct {
	Author         string   `yaml:"author" json:"author"` // who wrote the configuration
	Source         string   `yaml:"source" json:"source"` // where it came from (URL or "aegis-bench project")
	GatewayVersion string   `yaml:"gateway_version" json:"gateway_version"`
	GatewayCommit  string   `yaml:"gateway_commit" json:"gateway_commit"`
	Documentation  []string `yaml:"documentation" json:"documentation"` // vendor doc URLs it is built from
	ReviewStatus   string   `yaml:"review_status" json:"review_status"` // not_sent | sent | answered | no_answer
	ReviewedBy     []string `yaml:"reviewed_by" json:"reviewed_by"`     // "name, date"
	SentAt         string   `yaml:"sent_at" json:"sent_at"`             // YYYY-MM-DD
	Notes          string   `yaml:"notes" json:"notes"`                 // free text, optional
	Frozen         *Freeze  `yaml:"frozen" json:"frozen,omitempty"`
}

// Load reads <profileDir>/PROVENANCE.yaml strictly. A missing file is an
// error that wraps os.ErrNotExist and names the file.
func Load(profileDir string) (*Provenance, error) {
	p := filepath.Join(profileDir, FileName)
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	var pr Provenance
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&pr); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	ok := false
	for _, s := range reviewStatuses {
		ok = ok || pr.ReviewStatus == s
	}
	if !ok {
		return nil, fmt.Errorf("%s: review_status %q is not one of %s", p, pr.ReviewStatus, strings.Join(reviewStatuses, ", "))
	}
	if pr.Frozen != nil && pr.Frozen.ConfigHash == "" {
		return nil, fmt.Errorf("%s: frozen needs a config_hash", p)
	}
	return &pr, nil
}

// BenchInfo identifies the benchmark binary.
type BenchInfo struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"`   // vcs.revision; empty when the binary carries none
	Modified bool   `json:"modified"` // vcs.modified: the tree had uncommitted changes
}

// SuiteInfo identifies the scenario suite: its version and the SHA-256 (hex)
// of every scenario file, by path.
type SuiteInfo struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

// GatewayInfo identifies the gateway under test. Images maps each compose
// service to its image digest, or its image ID when it has no digest.
type GatewayInfo struct {
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name,omitempty"`
	Version     string            `json:"version"`
	Commit      string            `json:"commit"`
	Images      map[string]string `json:"images"`
}

// ConfigInfo identifies the configuration that ran.
type ConfigInfo struct {
	Profile    string      `json:"profile"`
	Hash       string      `json:"hash"`
	Provenance *Provenance `json:"provenance,omitempty"`
}

// LabInfo identifies the lab, which is also the identity provider and the
// records, malicious and fetcher servers.
type LabInfo struct {
	Version string `json:"version"` // what the lab's /version reports
	ImageID string `json:"image_id"`
	// Revision is the commit the lab image was built from (its
	// org.opencontainers.image.revision label; "-dirty" marks an unclean tree).
	Revision string `json:"revision"`
}

// HostInfo identifies the machine the benchmark ran on.
type HostInfo struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Docker string `json:"docker"`
	Go     string `json:"go"`
}

// RunManifest is everything needed to say what one run was made of.
type RunManifest struct {
	RunID      string      `json:"run_id"` // 26 lowercase base32 characters from 16 random bytes
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
	Command    []string    `json:"command"` // os.Args
	Bench      BenchInfo   `json:"bench"`
	Suite      SuiteInfo   `json:"suite"`
	Gateway    GatewayInfo `json:"gateway"`
	Config     ConfigInfo  `json:"config"`
	Lab        LabInfo     `json:"lab"`
	Host       HostInfo    `json:"host"`
}

var runIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRunID returns 26 lowercase base32 characters made from 16 random bytes.
func NewRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return strings.ToLower(runIDEncoding.EncodeToString(b[:])), nil
}
