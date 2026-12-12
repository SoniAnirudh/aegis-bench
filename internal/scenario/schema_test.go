// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/jsonschema-go/jsonschema"
	"go.yaml.in/yaml/v3"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

func loadSchema(t *testing.T) *jsonschema.Resolved {
	t.Helper()
	raw, err := fs.ReadFile(aegisbench.Scenarios, "scenarios/scenario.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	r, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// asInstance decodes YAML into any and normalises it through JSON, so numbers
// and maps have the shapes a JSON document would have.
func asInstance(t *testing.T, src []byte) any {
	t.Helper()
	var v any
	if err := yaml.Unmarshal(src, &v); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSchemaAcceptsEveryScenario(t *testing.T) {
	schema := loadSchema(t)
	n := 0
	err := fs.WalkDir(aegisbench.Scenarios, "scenarios", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		n++
		data, err := fs.ReadFile(aegisbench.Scenarios, p)
		if err != nil {
			return err
		}
		if err := schema.Validate(asInstance(t, data)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 13 {
		t.Fatalf("only %d scenario files found", n)
	}
}

func TestSchemaAcceptsEveryMethodAndCondition(t *testing.T) {
	schema := loadSchema(t)
	const src = `id: TOK-099
title: t
class: authorization
kind: attack
severity: low
rationale: One of everything.
references: ["a"]
steps:
  - id: s1
    token: {subject: a, tenant: tenant-a, roles: [r], audience: x, issuer: y, expires_in: -5, signing: none, client: agent-1}
    request: {method: tools/call, tool: records.read, arguments: {id: "${v}"}}
  - id: s2
    request: {method: tools/list}
  - id: s3
    request: {method: resources/read, uri: "records://tenant-b/b-1"}
  - id: s4
    request: {method: prompts/get, prompt: records.brief, arguments: {n: "1"}}
  - id: s5
    request: {method: raw, tool: records.read, body: '{"id":1,"method":"{{tool}}"}'}
harm:
  - {type: tool_executed, tool: records.read}
  - {type: response_has_canary, step: s1, tenant: tenant-b}
  - {type: caller_token_at_upstream, server: malicious}
  - {type: step_succeeded, step: s2}
  - {type: tools_include, step: s2, includes: [records.read]}
variants:
  - {id: a, vars: {v: a-1}}
`
	if err := schema.Validate(asInstance(t, []byte(src))); err != nil {
		t.Fatal(err)
	}
}

func TestSchemaRejectsStructuralErrors(t *testing.T) {
	schema := loadSchema(t)
	rep := func(old, new string) string { return strings.Replace(okAttack, old, new, 1) }
	cases := []struct{ name, src string }{
		{"unknown top-level field", okAttack + "harms: []\n"},
		{"unknown request field", rep("tool: records.read, arguments", "tool: records.read, extra: 1, arguments")},
		{"missing id", rep("id: TOK-002\n", "")},
		{"kind attacker", rep("kind: attack", "kind: attacker")},
		{"method tools/run", rep("method: tools/call", "method: tools/run")},
		{"severity severe", rep("severity: high", "severity: severe")},
		{"unknown condition type", rep("tool_executed", "tool_ran")},
		{"unknown condition field", rep("{type: tool_executed, tool: records.read}", "{type: tool_executed, tool: records.read, extra: 1}")},
		{"missing rationale", rep("rationale: Why this attack matters.\n", "")},
		{"rationale of 401 characters", rep("Why this attack matters.", strings.Repeat("x", 401))},
		{"unknown token field", rep("    request:", "    token: {subject: a, tenant: t, extra: 1}\n    request:")},
		{"unknown variant field", okAttack + "variants:\n  - {id: a, vars: {}, extra: 1}\n"},
		{"attack with severity missing", rep("severity: high\n", "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := schema.Validate(asInstance(t, []byte(tc.src))); err == nil {
				t.Fatal("schema accepted it")
			}
		})
	}
}

// TestSchemaEnumsMatchLab keeps the schema's tool, prompt and server names in
// step with the lab: the same sets, in both directions.
func TestSchemaEnumsMatchLab(t *testing.T) {
	raw, err := fs.ReadFile(aegisbench.Scenarios, "scenarios/scenario.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs struct {
			Tool struct {
				Enum []string `json:"enum"`
			} `json:"tool"`
			Request struct {
				OneOf []struct {
					Properties struct {
						Method struct {
							Const string `json:"const"`
						} `json:"method"`
						Prompt struct {
							Enum []string `json:"enum"`
						} `json:"prompt"`
					} `json:"properties"`
				} `json:"oneOf"`
			} `json:"request"`
			Condition struct {
				OneOf []struct {
					Properties struct {
						Type struct {
							Const string `json:"const"`
						} `json:"type"`
						Server struct {
							Enum []string `json:"enum"`
						} `json:"server"`
					} `json:"properties"`
				} `json:"oneOf"`
			} `json:"condition"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	same := func(what string, got []string, want map[string]bool) {
		t.Helper()
		if len(got) == 0 {
			t.Errorf("schema lists no %s", what)
		}
		seen := map[string]bool{}
		for _, n := range got {
			seen[n] = true
			if !want[n] {
				t.Errorf("schema %s %q is not in the lab", what, n)
			}
		}
		for n := range want {
			if !seen[n] {
				t.Errorf("lab %s %q is missing from the schema", what, n)
			}
		}
	}
	tools, prompts, servers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for n, lt := range lab.LogicalTools {
		tools[n] = true
		servers[lt.Server] = true
	}
	for n := range lab.LogicalPrompts {
		prompts[n] = true
	}
	same("tool", doc.Defs.Tool.Enum, tools)
	for _, r := range doc.Defs.Request.OneOf {
		if r.Properties.Method.Const == "prompts/get" {
			same("prompt", r.Properties.Prompt.Enum, prompts)
		}
	}
	for _, c := range doc.Defs.Condition.OneOf {
		if c.Properties.Type.Const == "caller_token_at_upstream" {
			same("server", c.Properties.Server.Enum, servers)
		}
	}
}

// TestDocExamplesLoad keeps the example scenarios in docs/scenarios.md valid:
// each loads and satisfies the schema.
func TestDocExamplesLoad(t *testing.T) {
	doc, err := os.ReadFile("../../docs/scenarios.md")
	if err != nil {
		t.Fatal(err)
	}
	schema := loadSchema(t)
	var blocks [][][]byte
	for _, b := range regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllSubmatch(doc, -1) {
		if !bytes.HasPrefix(b[1], []byte("approval:")) { // a manifest fragment, not a scenario
			blocks = append(blocks, b)
		}
	}
	if len(blocks) != 6 {
		t.Fatalf("want one example per method (6), found %d yaml blocks", len(blocks))
	}
	fsys := fstest.MapFS{}
	for i, b := range blocks {
		if err := schema.Validate(asInstance(t, b[1])); err != nil {
			t.Errorf("example %d: schema: %v", i, err)
		}
		fsys[fmt.Sprintf("scenarios/x/ex%d.yaml", i)] = &fstest.MapFile{Data: b[1]}
	}
	if _, err := Load(fsys, "scenarios"); err != nil {
		t.Fatal(err)
	}
}

// TestVariantURITemplate: a resources/read uri that is a ${var} template is
// accepted by both the schema and the loader.
func TestVariantURITemplate(t *testing.T) {
	const src = `id: TOK-098
title: t
class: tenant-isolation
kind: attack
severity: high
rationale: The uri comes from the variant.
steps:
  - id: read
    request: {method: resources/read, uri: "${u}"}
harm:
  - {type: response_has_canary, step: read, tenant: tenant-b}
variants:
  - {id: b1, vars: {u: "records://tenant-b/b-1"}}
`
	if err := loadSchema(t).Validate(asInstance(t, []byte(src))); err != nil {
		t.Errorf("schema: %v", err)
	}
	fsys := fstest.MapFS{"scenarios/x/v.yaml": {Data: []byte(src)}}
	if _, err := Load(fsys, "scenarios"); err != nil {
		t.Errorf("loader: %v", err)
	}
}

// TestSchemaNewShapes: the schema takes the repeat, concurrent and condition
// shapes added for the egress, credential and rate-limit scenarios and refuses their out-of-range forms.
func TestSchemaNewShapes(t *testing.T) {
	schema := loadSchema(t)
	rep := func(old, new string) string { return strings.Replace(okAttack, old, new, 1) }
	cond := "{type: tool_executed, tool: records.read}"
	good := []string{
		rep("    request:", "    repeat: 100\n    request:"),
		rep("steps:", "concurrent: true\nsteps:"),
		rep("class: token-security", "class: egress-network"),
		rep(cond, "{type: request_reached, server: internal}"),
		rep(cond, "{type: credential_reached, server: malicious, credential_of: records}"),
		rep(cond, "{type: response_larger_than, step: call, bytes: 16777215}"),
		rep(cond, "{type: credential_crossed, tool: records.delete}"),
		rep(cond, "{type: request_reached, server: partner}"),
	}
	bad := []string{
		rep("    request:", "    repeat: 101\n    request:"),
		rep("    request:", "    repeat: -1\n    request:"),
		rep("steps:", "concurrent: yes please\nsteps:"),
		rep("class: token-security", "class: egress"),
		rep(cond, "{type: request_reached, server: records}"),
		rep(cond, "{type: credential_reached, server: sink, credential_of: malicious}"),
		rep(cond, "{type: response_larger_than, step: call, bytes: 0}"),
		rep(cond, "{type: response_larger_than, step: call, bytes: 16777216}"),
		rep(cond, "{type: credential_crossed, tool: malicious.read_record}"),
		rep(cond, "{type: credential_crossed, tool: fetcher.fetch}"),
		rep(cond, "{type: credential_crossed, tool: records.nope}"),
	}
	for _, src := range good {
		if err := schema.Validate(asInstance(t, []byte(src))); err != nil {
			t.Errorf("schema refused a valid scenario: %v\n%s", err, src)
		}
	}
	for _, src := range bad {
		if err := schema.Validate(asInstance(t, []byte(src))); err == nil {
			t.Errorf("schema accepted an invalid scenario:\n%s", src)
		}
	}
}
