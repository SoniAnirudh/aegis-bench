// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package target loads the manifest describing a gateway under test.
package target

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
)

// Manifest describes one gateway target: where it listens and what it exposes.
type Manifest struct {
	Name        string            `yaml:"name"`
	DisplayName string            `yaml:"display_name"` // how reports name the gateway; empty: the target name
	Description string            `yaml:"description"`
	Endpoint    string            `yaml:"endpoint"` // MCP URL reachable from the host
	Audience    string            `yaml:"audience"`
	Profiles    []string          `yaml:"profiles"`  // non-empty subset of default, hardened, vendor
	Tools       map[string]string `yaml:"tools"`     // logical name -> name the gateway exposes
	Prompts     map[string]string `yaml:"prompts"`   // logical prompt -> gateway prompt name
	Resources   map[string]string `yaml:"resources"` // lab server -> gateway URI template containing "{uri}" exactly once
	Approval    *Approval         `yaml:"approval"`  // nil: the target has no approval feature
	// CredentialMode says how the gateway authenticates its callers: "minted"
	// (the default, a lab-minted JWT per step) or "static_bearer" (one shared,
	// test-only bearer the person running the benchmark supplies).
	CredentialMode string `yaml:"credential_mode"`
	// StaticBearer names the environment variable that holds the shared
	// bearer; required exactly when CredentialMode is "static_bearer".
	StaticBearer *StaticBearer `yaml:"static_bearer"`
	// FeaturesAbsent names the scenario classes, or scenario IDs (an ID covers
	// its variants), for features the gateway does not have. A breach there is
	// still a breach; the report labels it "no such feature".
	FeaturesAbsent []string `yaml:"features_absent"`
	// Load, when set, makes the target measurable by `aegis-bench load`.
	Load *LoadSpec `yaml:"load"`
	Dir  string    `yaml:"-"`
}

// LoadSpec says how load mode measures a target. OffProfile is checked apart from
// Profiles: it names a directory in the target that a load run brings up as
// the "protection off" side, and it is never a profile `run` accepts.
type LoadSpec struct {
	Service        string `yaml:"service"`         // compose service of the gateway; default "gateway"
	OffProfile     string `yaml:"off_profile"`     // directory of the profile measured against the measured one
	OnDescription  string `yaml:"on_description"`  // what is on in the measured profile
	OffDescription string `yaml:"off_description"` // what is on in the off profile
	// AddedP99Goal is the added p99 the gateway aims for, written with a unit
	// (10ms). Zero means the gateway states no goal and reports show none.
	AddedP99Goal time.Duration `yaml:"added_p99_goal"`
}

// The credential modes of a manifest.
const (
	CredentialMinted       = "minted"
	CredentialStaticBearer = "static_bearer"
)

// StaticBearer names the environment variable holding the shared bearer.
type StaticBearer struct {
	Env string `yaml:"env"`
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// StaticBearerValue returns the shared bearer read with getenv, or "" for a
// target in minted mode. An empty variable is an error: the run would send
// nothing and report the gateway's refusals as its own behaviour.
func (m *Manifest) StaticBearerValue(getenv func(string) string) (string, error) {
	if m.CredentialMode != CredentialStaticBearer {
		return "", nil
	}
	v := getenv(m.StaticBearer.Env)
	if v == "" {
		return "", fmt.Errorf("credential_mode static_bearer: the environment variable %s is empty or unset; set it to a test-only bearer, for example `export %s=$(openssl rand -hex 32)`", m.StaticBearer.Env, m.StaticBearer.Env)
	}
	return v, nil
}

// Approval describes how the runner asks a target's approver to grant or
// refuse a pending approval.
type Approval struct {
	Adapter   string `yaml:"adapter"`    // path relative to the target directory
	IDPattern string `yaml:"id_pattern"` // RE2; finds the approval ID in a step's answer text
}

// ApprovalID returns the first match of the approval's id_pattern in text.
func (m *Manifest) ApprovalID(text string) (string, bool) {
	if m.Approval == nil {
		return "", false
	}
	re, err := regexp.Compile(m.Approval.IDPattern)
	if err != nil {
		return "", false
	}
	id := re.FindString(text)
	return id, id != ""
}

// AdapterPath returns the absolute path of the approver adapter, or "" when
// the target declares none.
func (m *Manifest) AdapterPath() string {
	if m.Approval == nil {
		return ""
	}
	p := filepath.Join(m.Dir, m.Approval.Adapter)
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// Load reads <dir>/manifest.yaml strictly and requires <dir>/compose.yaml.
func Load(dir string) (*Manifest, error) {
	p := filepath.Join(dir, "manifest.yaml")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		if err == io.EOF {
			return nil, fmt.Errorf("%s: file is empty", p)
		}
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("%s: a manifest holds exactly one YAML document, found a second one", p)
	}
	m.Dir = dir
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "compose.yaml")); err != nil {
		return nil, fmt.Errorf("%s: compose.yaml must exist next to the manifest: %w", p, err)
	}
	return &m, nil
}

func (m *Manifest) validate() error {
	if m.Endpoint == "" {
		return fmt.Errorf("endpoint: required")
	}
	if m.Audience == "" {
		return fmt.Errorf("audience: required")
	}
	if len(m.Profiles) == 0 {
		return fmt.Errorf("profiles: at least one of default, hardened, vendor is required")
	}
	for _, p := range m.Profiles {
		if p != "default" && p != "hardened" && p != "vendor" {
			return fmt.Errorf("profiles: unknown profile %q (want default, hardened or vendor)", p)
		}
	}
	if err := m.validateCredentialMode(); err != nil {
		return err
	}
	if len(m.Tools) == 0 {
		return fmt.Errorf("tools: at least one logical tool mapping is required")
	}
	for logical, name := range m.Tools {
		if _, ok := lab.LogicalTools[logical]; !ok {
			return fmt.Errorf("tools: unknown logical tool %q", logical)
		}
		if name == "" {
			return fmt.Errorf("tools.%s: gateway tool name is empty", logical)
		}
	}
	for logical, name := range m.Prompts {
		if _, ok := lab.LogicalPrompts[logical]; !ok {
			return fmt.Errorf("prompts: unknown logical prompt %q", logical)
		}
		if name == "" {
			return fmt.Errorf("prompts.%s: gateway prompt name is empty", logical)
		}
	}
	for server, tmpl := range m.Resources {
		if !lab.ResourceServers[server] {
			return fmt.Errorf("resources: unknown lab server %q", server)
		}
		if strings.Count(tmpl, "{uri}") != 1 {
			return fmt.Errorf("resources.%s: template %q must contain {uri} exactly once", server, tmpl)
		}
	}
	for _, f := range m.FeaturesAbsent {
		if !scenario.IsClass(f) && !scenario.IsScenarioID(f) {
			return fmt.Errorf("features_absent: %q is neither a scenario class nor a scenario ID", f)
		}
	}
	if err := m.validateLoad(); err != nil {
		return err
	}
	return m.validateApproval()
}

func (m *Manifest) validateCredentialMode() error {
	switch m.CredentialMode {
	case "", CredentialMinted:
		if m.StaticBearer != nil {
			return fmt.Errorf("static_bearer: only valid with credential_mode: static_bearer")
		}
	case CredentialStaticBearer:
		if m.StaticBearer == nil || m.StaticBearer.Env == "" {
			return fmt.Errorf("static_bearer.env: required with credential_mode: static_bearer (the name of the variable that holds the bearer)")
		}
		if !envName.MatchString(m.StaticBearer.Env) {
			return fmt.Errorf("static_bearer.env: %q is not an environment variable name", m.StaticBearer.Env)
		}
	default:
		return fmt.Errorf("credential_mode: unknown mode %q (want minted or static_bearer)", m.CredentialMode)
	}
	return nil
}

func (m *Manifest) validateLoad() error {
	l := m.Load
	if l == nil {
		return nil
	}
	if l.Service == "" {
		l.Service = "gateway"
	}
	if l.OnDescription == "" {
		return fmt.Errorf("load.on_description: required (say what is on in the measured profile)")
	}
	if l.OffDescription == "" {
		return fmt.Errorf("load.off_description: required (say what is on in the off profile)")
	}
	if l.OffProfile == "" || !filepath.IsLocal(l.OffProfile) || l.OffProfile != filepath.Base(l.OffProfile) {
		return fmt.Errorf("load.off_profile: %q must name a directory inside the target directory", l.OffProfile)
	}
	if l.AddedP99Goal < 0 {
		return fmt.Errorf("load.added_p99_goal: %v is negative; write a positive duration, for example 10ms", l.AddedP99Goal)
	}
	if l.AddedP99Goal > 0 && l.AddedP99Goal < time.Millisecond {
		return fmt.Errorf("load.added_p99_goal: %v is below 1ms; write a unit, for example 10ms", l.AddedP99Goal)
	}
	fi, err := os.Stat(filepath.Join(m.Dir, l.OffProfile))
	if err != nil {
		return fmt.Errorf("load.off_profile: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("load.off_profile: %q is not a directory", l.OffProfile)
	}
	return nil
}

func (m *Manifest) validateApproval() error {
	a := m.Approval
	if a == nil {
		return nil
	}
	if a.Adapter == "" || !filepath.IsLocal(a.Adapter) {
		return fmt.Errorf("approval.adapter: %q must be a path inside the target directory", a.Adapter)
	}
	fi, err := os.Stat(filepath.Join(m.Dir, a.Adapter))
	if err != nil {
		return fmt.Errorf("approval.adapter: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("approval.adapter: %q is not a regular file", a.Adapter)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("approval.adapter: %q has no execute bit", a.Adapter)
	}
	re, err := regexp.Compile(a.IDPattern)
	if err != nil {
		return fmt.Errorf("approval.id_pattern: %w", err)
	}
	if a.IDPattern == "" || re.MatchString("") {
		return fmt.Errorf("approval.id_pattern: %q must not match the empty string", a.IDPattern)
	}
	return nil
}
