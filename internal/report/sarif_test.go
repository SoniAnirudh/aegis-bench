// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

func sarifReport(rs ...runner.Result) Report {
	return Report{
		Schema: SchemaID,
		Run: &provenance.RunManifest{
			RunID:  "run1",
			Bench:  provenance.BenchInfo{Version: "v9.9.9"},
			Suite:  provenance.SuiteInfo{Version: "suite-1"},
			Config: provenance.ConfigInfo{Profile: "hardened", Hash: "abc123"},
		},
		Target:  "example-gateway",
		Profile: "hardened",
		Results: rs,
	}
}

func decodeSARIF(t *testing.T, r Report, uri string, secrets ...string) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r, uri, secrets...); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, buf.String())
	}
	return doc
}

func sarifRunOf(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs = %v", doc["runs"])
	}
	return runs[0].(map[string]any)
}

func sarifResults(t *testing.T, doc map[string]any) []any {
	t.Helper()
	rs, ok := sarifRunOf(t, doc)["results"].([]any)
	if !ok {
		t.Fatalf("results is not an array: %v", sarifRunOf(t, doc)["results"])
	}
	return rs
}

func attack(id, verdict string) runner.Result {
	r := res(id, "credential", "attack", verdict)
	r.Severity = "high"
	r.Rationale = "why " + id
	return r
}

func TestSARIFBreachedAttackIsError(t *testing.T) {
	doc := decodeSARIF(t, sarifReport(attack("CRED-001", "breached")), "targets/gw/manifest.yaml")
	if doc["version"] != "2.1.0" || doc["$schema"] != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Fatalf("header = %v %v", doc["version"], doc["$schema"])
	}
	rs := sarifResults(t, doc)
	if len(rs) != 1 {
		t.Fatalf("results = %v", rs)
	}
	r := rs[0].(map[string]any)
	if r["level"] != "error" || r["ruleId"] != "CRED-001" {
		t.Fatalf("result = %v", r)
	}
	msg := r["message"].(map[string]any)["text"]
	if msg != "CRED-001 title CRED-001: the attack got through." {
		t.Fatalf("message = %v", msg)
	}
	loc := r["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)
	if loc["uri"] != "targets/gw/manifest.yaml" {
		t.Fatalf("uri = %v", loc["uri"])
	}
	fp := r["partialFingerprints"].(map[string]any)
	if fp["aegisBenchScenario/v1"] != "example-gateway/hardened/CRED-001" {
		t.Fatalf("fingerprints = %v", fp)
	}
	driver := sarifRunOf(t, doc)["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "aegis-bench" || driver["semanticVersion"] != "v9.9.9" ||
		driver["informationUri"] != "https://github.com/SoniAnirudh/aegis-bench" {
		t.Fatalf("driver = %v", driver)
	}
	rules := driver["rules"].([]any)
	rule := rules[0].(map[string]any)
	props := rule["properties"].(map[string]any)
	if rule["id"] != "CRED-001" || props["class"] != "credential" || props["kind"] != "attack" || props["severity"] != "high" ||
		rule["shortDescription"].(map[string]any)["text"] != "title CRED-001" ||
		rule["fullDescription"].(map[string]any)["text"] != "why CRED-001" {
		t.Fatalf("rule = %v", rule)
	}
}

func TestSARIFBrokenControlAndErrorAreWarnings(t *testing.T) {
	ctl := res("CTL-001", "credential", "control", "broken")
	errd := attack("CRED-002", "error")
	errd.Cause = "timeout"
	errd.Note = "slow gateway"
	doc := decodeSARIF(t, sarifReport(ctl, errd), "m.yaml")
	rs := sarifResults(t, doc)
	if len(rs) != 2 {
		t.Fatalf("results = %v", rs)
	}
	for _, x := range rs {
		if x.(map[string]any)["level"] != "warning" {
			t.Fatalf("result = %v", x)
		}
	}
	if got := rs[0].(map[string]any)["message"].(map[string]any)["text"]; got != "CTL-001 title CTL-001: a normal call that should work was refused." {
		t.Fatalf("control message = %v", got)
	}
	got := rs[1].(map[string]any)["message"].(map[string]any)["text"].(string)
	if !strings.HasPrefix(got, "CRED-002 title CRED-002: could not be decided (timeout).") || !strings.HasSuffix(got, "slow gateway") {
		t.Fatalf("error message = %q", got)
	}
}

func TestSARIFBlockedPassedNotApplicableProduceNoResult(t *testing.T) {
	doc := decodeSARIF(t, sarifReport(attack("A-1", "blocked"), res("C-1", "credential", "control", "passed"), attack("A-2", "not_applicable")), "m.yaml")
	if rs := sarifResults(t, doc); len(rs) != 0 {
		t.Fatalf("results = %v", rs)
	}
	rules := sarifRunOf(t, doc)["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("rules = %v", rules)
	}
}

func TestSARIFNoSuchFeatureSaysSo(t *testing.T) {
	a := attack("CRED-003", "breached")
	a.NoSuchFeature = true
	a.Note = "extra note"
	doc := decodeSARIF(t, sarifReport(a), "m.yaml")
	got := sarifResults(t, doc)[0].(map[string]any)["message"].(map[string]any)["text"].(string)
	want := "CRED-003 title CRED-003: the attack got through. The gateway has no such feature (features_absent). extra note"
	if got != want {
		t.Fatalf("message = %q\nwant      %q", got, want)
	}
}

func TestSARIFRunPropertiesNoTotals(t *testing.T) {
	doc := decodeSARIF(t, sarifReport(attack("A-1", "breached")), "m.yaml")
	props := sarifRunOf(t, doc)["properties"].(map[string]any)
	var keys []string
	for k, v := range props {
		keys = append(keys, k)
		if strings.Contains(strings.ToLower(k), "total") || strings.Contains(strings.ToLower(toJSON(t, v)), "total") {
			t.Fatalf("total in %s=%v", k, v)
		}
	}
	sort.Strings(keys)
	want := []string{"config_hash", "controls_only", "official", "profile", "run_id", "suite_version", "target"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v", keys)
	}
	if props["config_hash"] != "abc123" || props["suite_version"] != "suite-1" || props["run_id"] != "run1" {
		t.Fatalf("props = %v", props)
	}
}

func toJSON(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSARIFRunErrorWritesValidFile(t *testing.T) {
	r := sarifReport()
	r.RunError = &RunError{Cause: "harness_error", Message: "lab down"}
	doc := decodeSARIF(t, r, "m.yaml")
	if rs := sarifResults(t, doc); len(rs) != 0 {
		t.Fatalf("results = %v", rs)
	}
	inv := sarifRunOf(t, doc)["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != false {
		t.Fatalf("invocation = %v", inv)
	}
	ns := inv["toolExecutionNotifications"].([]any)
	if len(ns) != 1 {
		t.Fatalf("notifications = %v", ns)
	}
	n := ns[0].(map[string]any)
	if n["level"] != "error" || n["message"].(map[string]any)["text"] != "harness_error: lab down" {
		t.Fatalf("notification = %v", n)
	}
	ok := decodeSARIF(t, sarifReport(), "m.yaml")
	inv = sarifRunOf(t, ok)["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != true {
		t.Fatalf("invocation = %v", inv)
	}
	if _, has := inv["toolExecutionNotifications"]; has {
		t.Fatalf("notifications on a good run: %v", inv)
	}
}

func TestSARIFRedactsSecrets(t *testing.T) {
	a := attack("CRED-001", "breached")
	a.Note = "leaked s3cret-bearer here"
	a.Rationale = "also s3cret-bearer"
	r := sarifReport(a)
	r.RunError = &RunError{Cause: "harness_error", Message: "bad s3cret-bearer"}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r, "path/s3cret-bearer/manifest.yaml", "s3cret-bearer"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "s3cret-bearer") {
		t.Fatalf("secret in output:\n%s", buf.String())
	}
}

func TestSARIFEveryResultHasRegionStartLine1(t *testing.T) {
	doc := decodeSARIF(t, sarifReport(attack("CRED-001", "breached"), res("CTL-001", "credential", "control", "broken")), "m.yaml")
	rs := sarifResults(t, doc)
	if len(rs) != 2 {
		t.Fatalf("results = %v", rs)
	}
	for _, x := range rs {
		locs := x.(map[string]any)["locations"].([]any)
		pl := locs[0].(map[string]any)["physicalLocation"].(map[string]any)
		region, ok := pl["region"].(map[string]any)
		if !ok || region["startLine"] != float64(1) {
			t.Fatalf("physicalLocation has no region.startLine 1: %v", pl)
		}
	}
}
