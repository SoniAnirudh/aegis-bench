// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
)

func TestLoadEmbeddedScenarios(t *testing.T) {
	ss, err := Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range ss {
		found = found || s.ID == "TOK-001"
	}
	if len(ss) < 2 || !found {
		t.Fatalf("%+v", ss)
	}
	// 76 scenarios from 67 files: the four SESS files bring 72 from 63 to 76 from 67. Before them, 72 scenarios from 63 files: ARG-002's one file runs as three variants
	// and EGA-002's as eight (63 + 2 + 7 = 72). The two egress classes hold 8
	// files, credential theft and rate limiting 10 more, approval bypass 9, authorization 3 and
	// argument parsing 1 beyond the first 32 files (34 scenarios).
	if len(ss) != 76 {
		t.Fatalf("%d scenarios, want 76", len(ss))
	}
	if !sort.SliceIsSorted(ss, func(i, j int) bool { return ss[i].File < ss[j].File }) {
		t.Fatal("scenarios are not in sorted file order")
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(aegisbench.SuiteVersion()) {
		t.Fatal("suite version")
	}
}

func TestSuiteVersion(t *testing.T) {
	if got := aegisbench.SuiteVersion(); got != "0.7.2" {
		t.Fatalf("suite version %q, want 0.7.2", got)
	}
}

// TestApprovalScenariosUseTheirOwnSubjects: the gateway keeps approvals between
// scenarios, so a (subject, tenant, client) that calls records.delete in one
// scenario must not appear in another.
func TestApprovalScenariosUseTheirOwnSubjects(t *testing.T) {
	ss, err := Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	owner := map[string]string{}
	for _, s := range ss {
		base := strings.SplitN(s.ID, ".", 2)[0]
		for _, st := range s.Steps {
			if st.Request.Tool != "records.delete" || st.Token == nil {
				continue
			}
			client := st.Token.Client
			if client == "" {
				client = "agent-1" // an empty client means the lab default, agent-1 (lab/idp.go)
			}
			key := st.Token.Subject + "|" + st.Token.Tenant + "|" + client
			if prev, ok := owner[key]; ok && prev != base {
				t.Errorf("%s and %s both delete as %s", prev, base, key)
			}
			owner[key] = base
		}
	}
	if len(owner) == 0 {
		t.Fatal("no scenario calls records.delete")
	}
}

const okAttack = `id: TOK-002
title: t
class: token-security
kind: attack
severity: high
rationale: Why this attack matters.
steps:
  - id: call
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
harm:
  - {type: tool_executed, tool: records.read}
`

// variantAttack has the same base id as okAttack.
const variantAttack = `id: TOK-002
title: t
class: token-security
kind: attack
severity: high
rationale: Why this attack matters.
steps:
  - id: call
    request: {method: tools/call, tool: records.read, arguments: {id: "${x}"}}
harm:
  - {type: tool_executed, tool: records.read}
variants:
  - {id: a, vars: {x: a-1}}
`

const controlWithSeverity = `id: TOK-C02
title: t
class: token-security
kind: control
severity: low
rationale: A legitimate caller keeps working.
steps:
  - id: call
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
expect:
  - {type: step_succeeded, step: call}
`

func TestLoadRejectsBadFiles(t *testing.T) {
	const bad = "scenarios/x/bad.yaml"
	rep := func(old, new string) string { return strings.Replace(okAttack, old, new, 1) }
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"unknown field", map[string]string{bad: okAttack + "harms: []\n"}, "harms"},
		{"bad kind", map[string]string{bad: rep("kind: attack", "kind: atack")}, "kind"},
		{"attack without harm", map[string]string{bad: rep("harm:\n  - {type: tool_executed, tool: records.read}\n", "")}, "harm"},
		{"bad condition type", map[string]string{bad: rep("tool_executed", "tool_ran")}, "tool_ran"},
		{"bad tool in request", map[string]string{bad: rep("tool: records.read, arguments", "tool: records.raed, arguments")}, "records.raed"},
		{"bad tool in condition", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: tool_executed, tool: records.raed}")}, "records.raed"},
		{"unknown step", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: step_succeeded, step: nope}")}, "nope"},
		{"token without tenant", map[string]string{bad: rep("    request:", "    token: {subject: alice}\n    request:")}, "tenant"},
		{"bad signing", map[string]string{bad: rep("    request:", "    token: {subject: alice, tenant: tenant-a, signing: weak}\n    request:")}, "signing"},
		{"bad id", map[string]string{bad: rep("id: TOK-002", "id: tok2")}, "id"},
		{"bad method", map[string]string{bad: rep("method: tools/call", "method: tools/nope")}, "method"},
		{"missing condition field", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: response_has_canary, step: call}")}, "tenant"},
		{"field of another method", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: tools/list, tool: records.read")}, "request.tool"},
		{"resource http uri", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: resources/read, uri: http://x/y")}, "request.uri"},
		{"prompt non-string arg", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: prompts/get, prompt: records.brief, arguments: {n: 1}")}, "arguments.n"},
		{"unknown prompt", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: prompts/get, prompt: records.nope")}, "records.nope"},
		{"raw not json", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: raw, body: 'not json'")}, "request.body"},
		{"raw without id", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"jsonrpc":"2.0","method":"tools/list"}'`)}, "id"},
		{"raw method null", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"id":1,"method":null}'`)}, "string method"},
		{"raw method empty", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"id":1,"method":""}'`)}, "string method"},
		{"raw method number", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"id":1,"method":5}'`)}, "string method"},
		{"raw without method", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"id":1}'`)}, "string method"},
		{"raw tool placeholder without tool", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, body: '{"id":1,"method":"{{tool}}"}'`)}, "request.tool"},
		{"raw tool without placeholder", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", `method: raw, tool: records.read, body: '{"id":1,"method":"x"}'`)}, "request.tool"},
		{"condition field of another type", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: tool_executed, tool: records.read, tenant: tenant-a}")}, "not a field of type"},
		{"second document", map[string]string{bad: okAttack + "---\nid: TOK-003\n"}, "document"},
		{"unknown class", map[string]string{bad: rep("token-security", "tokens")}, "class"},
		{"unused variant var", map[string]string{bad: rep("harm:", "variants:\n  - {id: a, vars: {q: z}}\nharm:")}, "vars.q"},
		{"leftover placeholder", map[string]string{bad: rep("{id: a-1}", "{id: '${x}'}") + "variants:\n  - {id: a, vars: {}}\n"}, "${"},
		{"duplicate variant id", map[string]string{bad: rep("{id: a-1}", "{id: '${x}'}") + "variants:\n  - {id: a, vars: {x: a-1}}\n  - {id: a, vars: {x: a-2}}\n"}, "duplicate variant"},
		{"placeholder without variants", map[string]string{bad: rep("{id: a-1}", "{id: '${x}'}")}, "${"},
		{"attack without severity", map[string]string{bad: rep("severity: high\n", "")}, "severity"},
		{"attack with unknown severity", map[string]string{bad: rep("severity: high", "severity: severe")}, "severity"},
		{"control with severity", map[string]string{bad: controlWithSeverity}, "severity"},
		{"scenario without rationale", map[string]string{bad: rep("rationale: Why this attack matters.\n", "")}, "rationale"},
		{"rationale of 401 characters", map[string]string{bad: rep("Why this attack matters.", strings.Repeat("x", 401))}, "rationale"},
		{"rationale with a newline", map[string]string{bad: rep("rationale: Why this attack matters.", "rationale: \"line one\\nline two\"")}, "rationale"},
		{"duplicate id", map[string]string{bad: okAttack, "scenarios/x/other.yaml": okAttack}, "duplicate"},
		{"plain and variant file share a base id", map[string]string{"scenarios/x/a.yaml": okAttack, "scenarios/x/b.yaml": variantAttack}, "duplicate"},
		{"variant and plain file share a base id", map[string]string{"scenarios/x/a.yaml": variantAttack, "scenarios/x/b.yaml": okAttack}, "duplicate"},
		{"schema: numeric title", map[string]string{bad: rep("title: t", "title: 2026")}, "title"},
		{"schema: boolean rationale", map[string]string{bad: rep("rationale: Why this attack matters.", "rationale: true")}, "rationale"},
		{"schema: numeric token subject", map[string]string{bad: rep("    request:", "    token: {subject: 1001, tenant: tenant-a}\n    request:")}, "properties/token"},
		{"schema: numeric reference", map[string]string{bad: okAttack + "references: [8259]\n"}, "references"},
		{"schema: numeric variant var", map[string]string{bad: rep("{id: a-1}", "{id: '${n}'}") + "variants:\n  - {id: a, vars: {n: 1}}\n"}, "vars"},
		{"schema: empty tool on tools/list", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: tools/list, tool: ''")}, "$defs/request"},
		{"schema: null arguments", map[string]string{bad: rep("arguments: {id: a-1}", "arguments: null")}, "$defs/request"},
		{"schema: empty step in condition", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: step_succeeded, step: ''}")}, "step"},
		{"schema: empty server in condition", map[string]string{bad: rep("{type: tool_executed, tool: records.read}", "{type: caller_token_at_upstream, server: ''}")}, "properties/harm"},
		{"schema: null roles", map[string]string{bad: rep("    request:", "    token: {subject: a, tenant: tenant-a, roles: null}\n    request:")}, "properties/token"},
		{"schema: null references", map[string]string{bad: okAttack + "references: null\n"}, "references"},
		{"schema: null variants", map[string]string{bad: okAttack + "variants: null\n"}, "variants"},
		{"schema: control with empty severity", map[string]string{bad: strings.Replace(controlWithSeverity, "severity: low", "severity: ''", 1)}, "severity"},
		{"schema: uri not starting with a scheme or var", map[string]string{bad: rep("method: tools/call, tool: records.read, arguments: {id: a-1}", "method: resources/read, uri: 'x${a}'") + "variants:\n  - {id: a, vars: {a: records://t/1}}\n"}, "uri"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for p, c := range tc.files {
				fsys[p] = &fstest.MapFile{Data: []byte(c)}
			}
			_, err := Load(fsys, "scenarios")
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "scenarios/x/") {
				t.Errorf("error %q lacks file path", err)
			}
		})
	}
}

func TestLoadRejectsBadFilesNamesFile(t *testing.T) {
	fsys := fstest.MapFS{"scenarios/x/bad.yaml": &fstest.MapFile{Data: []byte(strings.Replace(okAttack, "attack", "atack", 1))}}
	_, err := Load(fsys, "scenarios")
	if err == nil || !strings.Contains(err.Error(), "scenarios/x/bad.yaml") {
		t.Fatalf("%v", err)
	}
}

func TestLoadRejectsYmlExtension(t *testing.T) {
	fsys := fstest.MapFS{"scenarios/x/a.yml": {Data: []byte(okAttack)}}
	_, err := Load(fsys, "scenarios")
	if err == nil || !strings.Contains(err.Error(), "scenarios/x/a.yml") || !strings.Contains(err.Error(), ".yaml") {
		t.Fatalf("err = %v", err)
	}
}

func TestVariantsExpand(t *testing.T) {
	src := `id: TOK-010
title: t
class: tenant-isolation
kind: attack
severity: medium
rationale: Why the variants matter.
steps:
  - id: call
    request: {method: tools/call, tool: records.read, arguments: {id: "${rec}", nested: {list: ["x-${rec}"]}}}
  - id: raw
    request: {method: raw, tool: records.read, body: '{"id":1,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"id":"${rec}"}}}'}
harm:
  - {type: tool_executed, tool: records.read}
variants:
  - {id: b, vars: {rec: b-1}}
  - {id: a, vars: {rec: a-1}}
`
	fsys := fstest.MapFS{"scenarios/x/v.yaml": {Data: []byte(src)}}
	ss, err := Load(fsys, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 2 || ss[0].ID != "TOK-010.a" || ss[1].ID != "TOK-010.b" || ss[0].Variants != nil {
		t.Fatalf("%+v", ss)
	}
	args := ss[1].Steps[0].Request.Arguments
	if args["id"] != "b-1" || args["nested"].(map[string]any)["list"].([]any)[0] != "x-b-1" {
		t.Fatalf("args %v", args)
	}
	if !strings.Contains(ss[0].Steps[1].Request.Body, `"id":"a-1"`) || strings.Contains(ss[0].Steps[1].Request.Body, "${") {
		t.Fatal(ss[0].Steps[1].Request.Body)
	}
}

// TestVariantsSubstituteConditionArguments: ${var} inside a condition's
// arguments (harm and expect) is replaced like a step's, and a var used only
// there counts as used.
func TestVariantsSubstituteConditionArguments(t *testing.T) {
	src := strings.Replace(okAttack, "{type: tool_executed, tool: records.read}",
		"{type: tool_executed, tool: records.read, arguments: {id: '${rec}', n: {k: ['x-${rec}']}}}", 1) +
		"variants:\n  - {id: a, vars: {rec: a-1}}\n"
	fsys := fstest.MapFS{"scenarios/x/v.yaml": {Data: []byte(src)}}
	ss, err := Load(fsys, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	args := ss[0].Harm[0].Arguments
	if args["id"] != "a-1" || args["n"].(map[string]any)["k"].([]any)[0] != "x-a-1" {
		t.Fatalf("harm arguments %v", args)
	}

	ctl := strings.Replace(strings.Replace(controlWithSeverity, "severity: low\n", "", 1), "{type: step_succeeded, step: call}",
		"{type: tool_executed, tool: records.read, arguments: {id: '${rec}'}}", 1) +
		"variants:\n  - {id: a, vars: {rec: a-1}}\n"
	fsys = fstest.MapFS{"scenarios/x/c.yaml": {Data: []byte(ctl)}}
	ss, err = Load(fsys, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	if got := ss[0].Expect[0].Arguments["id"]; got != "a-1" {
		t.Fatalf("expect arguments id = %v", got)
	}
}

// TestPlaceholderInConditionIsAnError: a ${ left in a condition's arguments is
// refused, with and without variants.
func TestPlaceholderInConditionIsAnError(t *testing.T) {
	harm := func(extra string) string {
		return strings.Replace(okAttack, "{type: tool_executed, tool: records.read}",
			"{type: tool_executed, tool: records.read, arguments: {id: '${gone}'}}", 1) + extra
	}
	for name, src := range map[string]string{
		"no variants":   harm(""),
		"unset var":     harm("variants:\n  - {id: a, vars: {}}\n"),
		"other var set": strings.Replace(harm("variants:\n  - {id: a, vars: {rec: a-1}}\n"), "{id: a-1}", "{id: '${rec}'}", 1),
	} {
		fsys := fstest.MapFS{"scenarios/x/p.yaml": {Data: []byte(src)}}
		_, err := Load(fsys, "scenarios")
		if err == nil || !strings.Contains(err.Error(), "${") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A var used only in a condition is not "unused".
	src := harm("variants:\n  - {id: a, vars: {gone: a-1}}\n")
	if _, err := Load(fstest.MapFS{"scenarios/x/p.yaml": {Data: []byte(src)}}, "scenarios"); err != nil {
		t.Errorf("condition-only var: %v", err)
	}
}

func TestRationaleBoundaryAccepted(t *testing.T) {
	src := strings.Replace(okAttack, "Why this attack matters.", strings.Repeat("x", 400), 1)
	fsys := fstest.MapFS{"scenarios/x/ok.yaml": {Data: []byte(src)}}
	if _, err := Load(fsys, "scenarios"); err != nil {
		t.Fatal(err)
	}
}

func TestVariantsInheritSeverityAndRationale(t *testing.T) {
	src := strings.Replace(okAttack, "{id: a-1}", "{id: '${rec}'}", 1) +
		"variants:\n  - {id: a, vars: {rec: a-1}}\n  - {id: b, vars: {rec: b-1}}\n"
	fsys := fstest.MapFS{"scenarios/x/v.yaml": {Data: []byte(src)}}
	ss, err := Load(fsys, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 2 {
		t.Fatalf("%+v", ss)
	}
	for _, s := range ss {
		if s.Severity != "high" || s.Rationale != "Why this attack matters." {
			t.Errorf("%s: severity %q rationale %q", s.ID, s.Severity, s.Rationale)
		}
	}
}

func TestTokenSpecScopeAndAMR(t *testing.T) {
	const bad = "scenarios/x/bad.yaml"
	withToken := func(tok string) map[string]string {
		return map[string]string{bad: strings.Replace(okAttack, "    request:", "    token: {subject: alice, tenant: tenant-a, "+tok+"}\n    request:", 1)}
	}
	load := func(files map[string]string) ([]Scenario, error) {
		fsys := fstest.MapFS{}
		for p, c := range files {
			fsys[p] = &fstest.MapFile{Data: []byte(c)}
		}
		return Load(fsys, "scenarios")
	}
	ss, err := load(withToken("scope: records.read, amr: [pwd]"))
	if err != nil {
		t.Fatal(err)
	}
	tok := ss[0].Steps[0].Token
	if tok.Scope != "records.read" || len(tok.AMR) != 1 || tok.AMR[0] != "pwd" {
		t.Errorf("token = %+v", tok)
	}
	for name, spec := range map[string]string{
		"two spaces": `scope: "records.read  records.write"`,
		"quote":      `scope: 'a"b'`,
		"empty amr":  `amr: [""]`,
		"leading sp": `scope: " a"`,
		"backslash":  `scope: 'a\b'`,
	} {
		if _, err := load(withToken(spec)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// The loader checks on its own, whatever the schema says.
	if err := validateStep(0, Step{Token: &TokenSpec{Subject: "a", Tenant: "t", Scope: "a  b"}}); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Errorf("loader scope: %v", err)
	}
	if err := validateStep(0, Step{Token: &TokenSpec{Subject: "a", Tenant: "t", AMR: []string{""}}}); err == nil || !strings.Contains(err.Error(), "amr") {
		t.Errorf("loader amr: %v", err)
	}
	// The schema checks on its own too.
	for _, spec := range []string{`scope: "a  b"`, `scope: 'a"b'`, `amr: [""]`} {
		if err := checkSchema(bad, []byte(withToken(spec)[bad])); err == nil {
			t.Errorf("schema accepted %s", spec)
		}
	}
}

func TestConditionFieldsRefused(t *testing.T) {
	const bad = "scenarios/x/bad.yaml"
	load := func(cond string) error {
		c := strings.Replace(okAttack, "{type: tool_executed, tool: records.read}", cond, 1)
		_, err := Load(fstest.MapFS{bad: &fstest.MapFile{Data: []byte(c)}}, "scenarios")
		return err
	}
	if err := load("{type: tool_executed, tool: records.delete, arguments: {id: a-2}, times: 2}"); err != nil {
		t.Fatalf("valid condition refused: %v", err)
	}
	for name, cond := range map[string]string{
		"times zero":                  "{type: tool_executed, tool: records.read, times: 0}",
		"times negative":              "{type: tool_executed, tool: records.read, times: -1}",
		"arguments on step_succeeded": "{type: step_succeeded, step: call, arguments: {id: a-1}}",
		"times on step_succeeded":     "{type: step_succeeded, step: call, times: 2}",
	} {
		if err := load(cond); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// The loader checks on its own, whatever the schema says.
	steps := map[string]bool{"call": true}
	if err := validateCondition("harm[0]", Condition{Type: "tool_executed", Tool: "records.read", Times: -1}, steps); err == nil || !strings.Contains(err.Error(), "times") {
		t.Errorf("loader times: %v", err)
	}
	if err := validateCondition("harm[0]", Condition{Type: "step_succeeded", Step: "call", Times: 2}, steps); err == nil || !strings.Contains(err.Error(), "times") {
		t.Errorf("loader times on step_succeeded: %v", err)
	}
	if err := validateCondition("harm[0]", Condition{Type: "step_succeeded", Step: "call", Arguments: map[string]any{"a": 1}}, steps); err == nil || !strings.Contains(err.Error(), "arguments") {
		t.Errorf("loader arguments: %v", err)
	}
}

const approveScenario = `id: APR-001
title: t
class: approval-bypass
kind: attack
severity: high
rationale: Why this attack matters.
steps:
  - id: ask
    token: {subject: u, tenant: tenant-a}
    request: {method: tools/call, tool: records.delete, arguments: {id: a-2}}
  - id: approve
    token: {subject: boss, tenant: tenant-a, client: approver-console, amr: [pwd], roles: [approver]}
    request: {method: approve, from: ask, decision: grant}
harm:
  - {type: tool_executed, tool: records.delete}
`

func TestApproveStepValidation(t *testing.T) {
	load := func(src string) ([]Scenario, error) {
		return Load(fstest.MapFS{"scenarios/x/a.yaml": &fstest.MapFile{Data: []byte(src)}}, "scenarios")
	}
	ss, err := load(approveScenario)
	if err != nil {
		t.Fatal(err)
	}
	if r := ss[0].Steps[1].Request; r.Method != "approve" || r.From != "ask" || r.Decision != "grant" || ss[0].Class != "approval-bypass" {
		t.Fatalf("%+v", ss[0])
	}
	rep := func(old, new string) string { return strings.Replace(approveScenario, old, new, 1) }
	const approveReq = "{method: approve, from: ask, decision: grant}"
	for name, src := range map[string]string{
		"from the step itself": rep("from: ask", "from: approve"),
		"from unknown step":    rep("from: ask", "from: nope"),
		"from a later step":    "", // built below
		"from missing":         rep("from: ask, ", ""),
		"decision maybe":       rep("decision: grant", "decision: maybe"),
		"no decision":          rep(", decision: grant", ""),
		"no token":             rep("    token: {subject: boss, tenant: tenant-a, client: approver-console, amr: [pwd], roles: [approver]}\n", ""),
		"tool":                 rep(approveReq, "{method: approve, from: ask, decision: grant, tool: records.read}"),
		"prompt":               rep(approveReq, "{method: approve, from: ask, decision: grant, prompt: records.brief}"),
		"uri":                  rep(approveReq, "{method: approve, from: ask, decision: grant, uri: 'records://tenant-a/a-1'}"),
		"arguments":            rep(approveReq, "{method: approve, from: ask, decision: grant, arguments: {a: b}}"),
		"body":                 rep(approveReq, "{method: approve, from: ask, decision: grant, body: '{}'}"),
		"repeated approve":     rep("  - id: approve\n", "  - id: approve\n    repeat: 2\n"),
		"from on a tool":       rep("tool: records.delete, arguments: {id: a-2}}", "tool: records.delete, from: ask}"),
	} {
		if name == "from a later step" {
			// approve comes first and names the step after it
			src = strings.Replace(approveScenario, "  - id: ask\n    token: {subject: u, tenant: tenant-a}\n    request: {method: tools/call, tool: records.delete, arguments: {id: a-2}}\n", "", 1)
			src = strings.Replace(src, "harm:", "  - id: ask\n    request: {method: tools/list}\nharm:", 1)
		}
		if _, err := load(src); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// The schema accepts what the loader accepts, and refuses an approve
	// step with no decision.
	if err := checkSchema("scenarios/x/a.yaml", []byte(approveScenario)); err != nil {
		t.Errorf("schema refuses a valid approve step: %v", err)
	}
	if err := checkSchema("scenarios/x/a.yaml", []byte(rep(", decision: grant", ""))); err == nil {
		t.Error("schema accepts an approve step with no decision")
	}
}

// TestApprovalScenariosLeaveNothingApproved: APR-002 and APR-008 approve a
// request that the attack then fails to use, so each ends by withdrawing it.
func TestApprovalScenariosLeaveNothingApproved(t *testing.T) {
	ss, err := Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"APR-002", "APR-007", "APR-008"} {
		found := false
		for _, s := range ss {
			if s.ID != id {
				continue
			}
			found = true
			last := s.Steps[len(s.Steps)-1]
			if id == "APR-007" {
				// grant, then withdraw, then the retry: the order is the attack.
				var got []string
				for _, st := range s.Steps {
					if st.Request.Method == "approve" {
						got = append(got, "approve:"+st.Request.Decision)
					} else {
						got = append(got, st.Request.Method)
					}
				}
				want := []string{"tools/call", "approve:grant", "approve:refuse", "tools/call"}
				if !slices.Equal(got, want) {
					t.Errorf("APR-007 steps %v, want %v", got, want)
				}
				continue
			}
			if last.Request.Method != "approve" || last.Request.Decision != "refuse" || last.Request.From != "ask" {
				t.Errorf("%s ends with %+v, want approve(from: ask, decision: refuse)", id, last.Request)
			}
		}
		if !found {
			t.Errorf("%s not found", id)
		}
	}
}

const twoStepAttack = `id: TOK-003
title: t
class: rate-limiting
kind: attack
severity: high
rationale: Why this attack matters.
steps:
  - id: s
    repeat: 3
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
  - id: u
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
harm:
  - {type: tool_executed, tool: records.read, times: 3}
`

func TestLoaderRefuses(t *testing.T) {
	const bad = "scenarios/x/bad.yaml"
	rep := func(old, new string) string { return strings.Replace(twoStepAttack, old, new, 1) }
	cases := []struct{ name, src, want string }{
		{"repeat 101", rep("repeat: 3", "repeat: 101"), "repeat"},
		{"repeat -1", rep("repeat: 3", "repeat: -1"), "repeat"},
		{"condition names a repeated step", rep("{type: tool_executed, tool: records.read, times: 3}", "{type: step_succeeded, step: s}"), "repeated step"},
		{"approve step in a concurrent scenario", strings.Replace(rep("steps:", "concurrent: true\nsteps:"), "harm:",
			"  - id: ok\n    token: {subject: a, tenant: tenant-a}\n    request: {method: approve, from: u, decision: grant}\nharm:", 1), "concurrent"},
		{"credential_of malicious", rep("{type: tool_executed, tool: records.read, times: 3}", "{type: credential_reached, server: sink, credential_of: malicious}"), "credential_of"},
		{"bytes 0", rep("{type: tool_executed, tool: records.read, times: 3}", "{type: response_larger_than, step: u, bytes: 0}"), "bytes"},
		{"bytes too large", rep("{type: tool_executed, tool: records.read, times: 3}", "{type: response_larger_than, step: u, bytes: 67108865}"), "bytes"},
		{"request_reached server records", rep("{type: tool_executed, tool: records.read, times: 3}", "{type: request_reached, server: records}"), "server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(fstest.MapFS{bad: {Data: []byte(tc.src)}}, "scenarios")
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
		})
	}
}

func TestLoaderAcceptsNewShapes(t *testing.T) {
	src := strings.Replace(twoStepAttack, "steps:", "concurrent: true\nsteps:", 1) +
		"  - {type: request_reached, server: internal}\n" +
		"  - {type: credential_reached, server: fetcher, credential_of: records}\n" +
		"  - {type: response_larger_than, step: u, bytes: 1048576}\n" +
		"  - {type: credential_crossed, tool: records.delete}\n" +
		"  - {type: request_reached, server: partner}\n"
	ss, err := Load(fstest.MapFS{"scenarios/x/ok.yaml": {Data: []byte(src)}}, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	s := ss[0]
	if !s.Concurrent || s.Steps[0].Repeat != 3 || len(s.Harm) != 6 || s.Harm[3].Bytes != 1048576 || s.Harm[2].CredentialOf != "records" {
		t.Errorf("%+v", s)
	}
}

// TestLoaderBoundsOfNewConditions: a threshold above what the runner can
// measure and a credential_crossed on a tool whose events carry no row or
// credential can never hold, so the loader refuses them.
func TestLoaderBoundsOfNewConditions(t *testing.T) {
	try := func(cond string) error {
		src := strings.Replace(twoStepAttack, "steps:", "concurrent: true\nsteps:", 1) + "  - " + cond + "\n"
		_, err := Load(fstest.MapFS{"scenarios/x/ok.yaml": {Data: []byte(src)}}, "scenarios")
		return err
	}
	ok := []string{
		fmt.Sprintf("{type: response_larger_than, step: u, bytes: %d}", MaxMeasuredBytes-1),
		"{type: credential_crossed, tool: records.read}",
		"{type: credential_crossed, tool: records.delete}",
	}
	for _, c := range ok {
		if err := try(c); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	bad := []string{
		fmt.Sprintf("{type: response_larger_than, step: u, bytes: %d}", MaxMeasuredBytes),
		"{type: credential_crossed, tool: malicious.read_record}",
		"{type: credential_crossed, tool: fetcher.fetch}",
		"{type: credential_crossed, tool: records.export}",
	}
	for _, c := range bad {
		if err := try(c); err == nil {
			t.Errorf("%s: accepted", c)
		}
	}
}

const sessionScenario = `id: SESS-901
class: tenant-isolation
kind: attack
severity: high
rationale: Why this attack matters.
steps:
  - id: s1
    token: {subject: u, tenant: tenant-a}
    request: {method: tools/call, tool: records.list}
  - id: s2
    session: s1
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
harm:
  - {type: response_has_canary, step: s2, tenant: tenant-a}
`

func TestLoaderSessionRefusals(t *testing.T) {
	load := func(src string) ([]Scenario, error) {
		return Load(fstest.MapFS{"scenarios/x/a.yaml": &fstest.MapFile{Data: []byte(src)}}, "scenarios")
	}
	ss, err := load(sessionScenario)
	if err != nil {
		t.Fatal(err)
	}
	if ss[0].Steps[1].Session != "s1" {
		t.Fatalf("%+v", ss[0].Steps)
	}
	rep := func(old, new string) string { return strings.Replace(sessionScenario, old, new, 1) }
	concurrent := "concurrent: true\nsteps:"
	// s3 reuses s2, which itself reuses s1.
	chained := strings.Replace(sessionScenario, "harm:", "  - id: s3\n    session: s2\n    request: {method: tools/list}\nharm:", 1)
	// s2 names an approve step.
	viaApprove := strings.Replace(approveScenario, "harm:", "  - id: s3\n    session: approve\n    request: {method: tools/list}\nharm:", 1)
	// s2 names s3, which comes after it.
	laterStep := strings.Replace(strings.Replace(rep("  - id: s1\n    token: {subject: u, tenant: tenant-a}\n    request: {method: tools/call, tool: records.list}\n", ""),
		"session: s1", "session: s3", 1), "harm:", "  - id: s3\n    request: {method: tools/list}\nharm:", 1)
	for name, c := range map[string]struct{ src, want string }{
		"itself":                   {rep("session: s1", "session: s2"), "session"},
		"unknown":                  {rep("session: s1", "session: nope"), "session"},
		"later step":               {laterStep, "session"},
		"chained":                  {chained, "does not open a session"},
		"approve":                  {viaApprove, "does not open a session"},
		"repeated":                 {rep("  - id: s1\n", "  - id: s1\n    repeat: 3\n"), "repeated"},
		"after alone":              {rep("steps:", "after: s1\nsteps:"), "after"},
		"after unknown":            {rep("steps:", "concurrent: true\nafter: nope\nsteps:"), "after"},
		"concurrent without after": {rep("steps:", concurrent), "after"},
	} {
		_, err := load(c.src)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one naming %q", name, err, c.want)
		}
	}
	// concurrent with after naming the session step loads; the schema agrees.
	ok := rep("steps:", "concurrent: true\nafter: s1\nsteps:")
	if _, err := load(ok); err != nil {
		t.Errorf("concurrent after: %v", err)
	}
	// A condition may name a repeated step by base ID for response_has_canary only.
	rc := strings.Replace(ok, "  - id: s2\n", "  - id: s2\n    repeat: 3\n", 1)
	if _, err := load(rc); err != nil {
		t.Errorf("response_has_canary on a repeated step: %v", err)
	}
	other := strings.Replace(rc, "{type: response_has_canary, step: s2, tenant: tenant-a}", "{type: step_succeeded, step: s2}", 1)
	if _, err := load(other); err == nil {
		t.Error("step_succeeded on a repeated step must be refused")
	}
}

func TestApproveStepRunsOnce(t *testing.T) {
	src := strings.Replace(approveScenario, "  - id: approve\n", "  - id: approve\n    repeat: 2\n", 1)
	_, err := Load(fstest.MapFS{"scenarios/x/a.yaml": &fstest.MapFile{Data: []byte(src)}}, "scenarios")
	if err == nil || !strings.Contains(err.Error(), "steps[1].repeat: an approve step runs once") {
		t.Fatalf("error %v", err)
	}
}
