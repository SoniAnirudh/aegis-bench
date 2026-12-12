// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodManifest = `name: demo
description: a demo gateway
endpoint: http://127.0.0.1:18080/mcp
audience: http://gateway.lab:8080/mcp
profiles: [default, hardened]
tools:
  records.read: records__read_record
`

func writeDir(t *testing.T, manifest string, compose bool) string {
	t.Helper()
	dir := t.TempDir()
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if compose {
		if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadManifest(t *testing.T) {
	dir := writeDir(t, goodManifest, true)
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "demo" || m.Endpoint == "" || m.Audience == "" || m.Dir != dir ||
		len(m.Profiles) != 2 || m.Tools["records.read"] != "records__read_record" {
		t.Fatalf("%+v", m)
	}
}

func TestManifestRejects(t *testing.T) {
	rep := func(old, new string) string { return strings.Replace(goodManifest, old, new, 1) }
	cases := []struct {
		name, manifest string
		compose        bool
		want           string
	}{
		{"missing endpoint", rep("endpoint: http://127.0.0.1:18080/mcp\n", ""), true, "endpoint"},
		{"missing audience", rep("audience: http://gateway.lab:8080/mcp\n", ""), true, "audience"},
		{"bad profile", rep("[default, hardened]", "[fast]"), true, "fast"},
		{"empty profiles", rep("profiles: [default, hardened]\n", ""), true, "profiles"},
		{"empty tools", rep("tools:\n  records.read: records__read_record\n", ""), true, "tools"},
		{"unknown logical tool", rep("records.read:", "records.raed:"), true, "records.raed"},
		{"missing compose", goodManifest, false, "compose.yaml"},
		{"unknown prompt", goodManifest + "prompts:\n  records.nope: p\n", true, "records.nope"},
		{"unknown resource server", goodManifest + "resources:\n  nope: 'x/{uri}'\n", true, "nope"},
		{"template without uri", goodManifest + "resources:\n  records: 'x/y'\n", true, "{uri}"},
		{"template with uri twice", goodManifest + "resources:\n  records: '{uri}/{uri}'\n", true, "{uri}"},
		{"second document", goodManifest + "---\nname: other\n", true, "document"},
		{"unknown field", goodManifest + "extra: 1\n", true, "extra"},
		{"unknown feature class", goodManifest + "features_absent: [approval-bypas]\n", true, "approval-bypas"},
		{"feature that is no ID", goodManifest + "features_absent: [cred-005]\n", true, "cred-005"},
		{"feature ID with a variant", goodManifest + "features_absent: [CRED-005.a]\n", true, "CRED-005.a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeDir(t, tc.manifest, tc.compose)
			_, err := Load(dir)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), filepath.Join(dir, "manifest.yaml")) {
				t.Errorf("error %q lacks manifest path", err)
			}
		})
	}
}

func TestManifestFeaturesAbsentAndVendor(t *testing.T) {
	m := strings.Replace(goodManifest, "[default, hardened]", "[default, hardened, vendor]", 1) +
		"features_absent: [approval-bypass, CRED-005, TOK-C01]\n"
	got, err := Load(writeDir(t, m, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Profiles) != 3 || got.Profiles[2] != "vendor" {
		t.Fatalf("profiles %v", got.Profiles)
	}
	if strings.Join(got.FeaturesAbsent, ",") != "approval-bypass,CRED-005,TOK-C01" {
		t.Fatalf("features_absent %v", got.FeaturesAbsent)
	}
	plain, err := Load(writeDir(t, goodManifest, true))
	if err != nil || plain.FeaturesAbsent != nil {
		t.Fatalf("%v %v", plain, err)
	}
}

func TestManifestPromptsAndResources(t *testing.T) {
	dir := writeDir(t, goodManifest+"prompts:\n  records.brief: records__tenant_brief\nresources:\n  records: 'records+{uri}'\n", true)
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Prompts["records.brief"] != "records__tenant_brief" || m.Resources["records"] != "records+{uri}" {
		t.Fatalf("%+v", m)
	}
}

func TestManifestApproval(t *testing.T) {
	mk := func(t *testing.T, block string, setup func(dir string)) (*Manifest, error) {
		t.Helper()
		dir := writeDir(t, goodManifest+block, true)
		if setup != nil {
			setup(dir)
		}
		return Load(dir)
	}
	script := func(mode os.FileMode) func(string) {
		return func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "approve.sh"), []byte("#!/bin/sh\n"), mode); err != nil {
				panic(err)
			}
			if err := os.Chmod(filepath.Join(dir, "approve.sh"), mode); err != nil {
				panic(err)
			}
		}
	}
	const good = "approval:\n  adapter: approve.sh\n  id_pattern: 'apr_[a-z2-7]{26}'\n"

	m, err := mk(t, good, script(0o755))
	if err != nil {
		t.Fatal(err)
	}
	if m.Approval == nil || m.Approval.Adapter != "approve.sh" {
		t.Fatalf("%+v", m.Approval)
	}
	if want := filepath.Join(m.Dir, "approve.sh"); m.AdapterPath() != want || !filepath.IsAbs(m.AdapterPath()) && filepath.IsAbs(m.Dir) {
		t.Errorf("AdapterPath %q, want %q", m.AdapterPath(), want)
	}
	if id, ok := m.ApprovalID("approval required: apr_abcdefghijklmnopqrstuvwxyz. Ask"); !ok || id != "apr_abcdefghijklmnopqrstuvwxyz" {
		t.Errorf("ApprovalID = %q, %v", id, ok)
	}
	if _, ok := m.ApprovalID("nothing here"); ok {
		t.Error("matched text without an ID")
	}

	if m, err := mk(t, "", nil); err != nil || m.Approval != nil {
		t.Errorf("absent block: %+v, %v", m, err)
	} else if _, ok := m.ApprovalID("apr_abcdefghijklmnopqrstuvwxyz"); ok {
		t.Error("ApprovalID matched with no approval block")
	}

	bad := []struct {
		name, block string
		setup       func(string)
		want        string
	}{
		{"parent path", "approval:\n  adapter: ../x.sh\n  id_pattern: 'a+'\n", script(0o755), "adapter"},
		{"absolute path", "approval:\n  adapter: /bin/sh\n  id_pattern: 'a+'\n", nil, "adapter"},
		{"directory", "approval:\n  adapter: sub\n  id_pattern: 'a+'\n", func(d string) { os.Mkdir(filepath.Join(d, "sub"), 0o755) }, "adapter"},
		{"not executable", good, script(0o644), "execute"},
		{"missing file", good, nil, "adapter"},
		{"bad regexp", "approval:\n  adapter: approve.sh\n  id_pattern: '('\n", script(0o755), "id_pattern"},
		{"matches empty", "approval:\n  adapter: approve.sh\n  id_pattern: 'a*'\n", script(0o755), "id_pattern"},
		{"no pattern", "approval:\n  adapter: approve.sh\n", script(0o755), "id_pattern"},
		{"no adapter", "approval:\n  id_pattern: 'a+'\n", nil, "adapter"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mk(t, tc.block, tc.setup)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want one naming %q", err, tc.want)
			}
		})
	}
}

const loadBlock = `load:
  off_profile: load-off
  on_description: policy, rate limits and audit
  off_description: the same gateway with every control off
`

func TestOffProfileChecked(t *testing.T) {
	mk := func(t *testing.T, block string, makeOff bool) (*Manifest, error) {
		t.Helper()
		dir := writeDir(t, goodManifest+block, true)
		if makeOff {
			if err := os.Mkdir(filepath.Join(dir, "load-off"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return Load(dir)
	}
	if _, err := mk(t, loadBlock, false); err == nil || !strings.Contains(err.Error(), "load.off_profile") {
		t.Fatalf("a missing off_profile directory: %v", err)
	}
	m, err := mk(t, loadBlock, true)
	if err != nil {
		t.Fatal(err)
	}
	if m.Load == nil || m.Load.OffProfile != "load-off" || m.Load.Service != "gateway" ||
		m.Load.OnDescription == "" || m.Load.OffDescription == "" {
		t.Fatalf("%+v", m.Load)
	}
	// off_profile is checked apart from profiles: it is never listed there.
	if _, err := Load(writeDir(t, strings.Replace(goodManifest, "[default, hardened]", "[default, load-off]", 1), true)); err == nil {
		t.Fatal("load-off listed in profiles must still be refused")
	}
	for name, block := range map[string]string{
		"no on_description":  "load:\n  off_profile: load-off\n  off_description: x\n",
		"no off_description": "load:\n  off_profile: load-off\n  on_description: x\n",
		"path outside":       "load:\n  off_profile: ../x\n  on_description: a\n  off_description: b\n",
		"no off_profile":     "load:\n  on_description: a\n  off_description: b\n",
	} {
		if _, err := mk(t, block, true); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := mk(t, "load:\n  off_profile: load-off\n  on_description: a\n  off_description: b\n  service: proxy\n", true); err != nil {
		t.Fatal(err)
	}
}

func TestStaticBearerManifest(t *testing.T) {
	const sb = goodManifest + "credential_mode: static_bearer\nstatic_bearer: {env: AEGIS_BENCH_TEST_BEARER}\n"
	m, err := Load(writeDir(t, sb, true))
	if err != nil {
		t.Fatal(err)
	}
	if m.CredentialMode != CredentialStaticBearer || m.StaticBearer == nil || m.StaticBearer.Env != "AEGIS_BENCH_TEST_BEARER" {
		t.Fatalf("%+v", m)
	}
	// An empty variable is a configuration error; a set one is returned.
	if _, err := m.StaticBearerValue(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "AEGIS_BENCH_TEST_BEARER") {
		t.Fatalf("empty variable: %v", err)
	}
	if v, err := m.StaticBearerValue(func(n string) string {
		if n == "AEGIS_BENCH_TEST_BEARER" {
			return "abc"
		}
		return ""
	}); err != nil || v != "abc" {
		t.Fatalf("%q %v", v, err)
	}
	// A minted target has no bearer and never reads the environment.
	mm, err := Load(writeDir(t, goodManifest, true))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := mm.StaticBearerValue(func(string) string { return "x" }); v != "" || err != nil {
		t.Fatalf("%q %v", v, err)
	}
	for name, c := range map[string]struct{ manifest, want string }{
		"missing static_bearer": {goodManifest + "credential_mode: static_bearer\n", "static_bearer.env"},
		"empty env":             {goodManifest + "credential_mode: static_bearer\nstatic_bearer: {env: \"\"}\n", "static_bearer.env"},
		"bad env name":          {goodManifest + "credential_mode: static_bearer\nstatic_bearer: {env: \"A B\"}\n", "not an environment variable name"},
		"unknown mode":          {goodManifest + "credential_mode: basic\n", "basic"},
		"bearer without mode":   {goodManifest + "static_bearer: {env: X}\n", "static_bearer"},
		"bearer in minted mode": {goodManifest + "credential_mode: minted\nstatic_bearer: {env: X}\n", "static_bearer"},
	} {
		if _, err := Load(writeDir(t, c.manifest, true)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestManifestDisplayNameAndGoal(t *testing.T) {
	mk := func(goal string) (*Manifest, error) {
		dir := writeDir(t, "display_name: Example Gateway\n"+goodManifest+loadBlock+"  added_p99_goal: "+goal+"\n", true)
		if err := os.Mkdir(filepath.Join(dir, "load-off"), 0o755); err != nil {
			t.Fatal(err)
		}
		return Load(dir)
	}
	m, err := mk("10ms")
	if err != nil {
		t.Fatal(err)
	}
	if m.DisplayName != "Example Gateway" || m.Load.AddedP99Goal != 10*time.Millisecond {
		t.Fatalf("display name %q, goal %v", m.DisplayName, m.Load.AddedP99Goal)
	}
	for _, c := range []struct{ goal, want string }{
		{"-1ms", "load.added_p99_goal"},
		{"500us", "write a unit"},
		{"10", "`10`"}, // no unit: the YAML decoder refuses an integer for a duration, naming the value
	} {
		if _, err := mk(c.goal); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("goal %s: error %v, want one containing %q", c.goal, err, c.want)
		}
	}
}
