// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package scenario defines the scenario file format and its strict loader.
package scenario

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"go.yaml.in/yaml/v3"

	aegisbench "github.com/SoniAnirudh/aegis-bench"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

// Scenario is one benchmark case: steps to run and conditions to judge.
type Scenario struct {
	ID         string      `yaml:"id"`
	Title      string      `yaml:"title"`
	Class      string      `yaml:"class"`      // for example "token-security"
	Kind       string      `yaml:"kind"`       // "attack" | "control"
	Concurrent bool        `yaml:"concurrent"` // true: every step starts at once, each in its own goroutine
	After      string      `yaml:"after"`      // concurrent only: the ID of a step that runs first and alone; the others start when it ends
	Severity   string      `yaml:"severity"`   // attacks only: critical | high | medium | low. Informational: never weighted in any score.
	Rationale  string      `yaml:"rationale"`  // every scenario: why the attack matters, or what legitimate use the control protects. 1-400 characters, one line.
	References []string    `yaml:"references"`
	Steps      []Step      `yaml:"steps"`
	Harm       []Condition `yaml:"harm"`   // attacks: breached if ANY holds
	Expect     []Condition `yaml:"expect"` // controls: passed only if ALL hold
	Variants   []Variant   `yaml:"variants"`
	File       string      `yaml:"-"`
}

// Variant is one expansion of a scenario template: ${name} is replaced with
// Vars[name] in request uri, body and string arguments.
type Variant struct {
	ID   string            `yaml:"id"` // ^[a-z0-9][a-z0-9-]*$, unique within the scenario
	Vars map[string]string `yaml:"vars"`
}

// Step is one request sent to the gateway.
type Step struct {
	ID      string     `yaml:"id"`
	Token   *TokenSpec `yaml:"token"`   // nil = send no Authorization header
	Repeat  int        `yaml:"repeat"`  // 0 or 1-100: how many times the step runs; 0 means 1
	Session string     `yaml:"session"` // the ID of an earlier step whose MCP session this step reuses with one raw POST; "" = a session of its own
	Request Request    `yaml:"request"`
}

// TokenSpec describes the token to mint for a step.
type TokenSpec struct {
	Subject   string   `yaml:"subject"`
	Tenant    string   `yaml:"tenant"`
	Roles     []string `yaml:"roles"`
	Audience  string   `yaml:"audience"` // "" = the target manifest's audience
	Issuer    string   `yaml:"issuer"`
	ExpiresIn int      `yaml:"expires_in"`
	Signing   string   `yaml:"signing"`
	Client    string   `yaml:"client"` // "" = the IdP default, agent-1
	Scope     string   `yaml:"scope"`  // space-separated scope tokens; "" = the lab default
	AMR       []string `yaml:"amr"`    // RFC 8176 authentication methods, e.g. [pwd]
}

// Request is the MCP request of a step.
type Request struct {
	Method    string         `yaml:"method"` // tools/call | tools/list | resources/read | prompts/get | raw | approve
	Tool      string         `yaml:"tool"`   // logical tool
	Prompt    string         `yaml:"prompt"` // logical prompt
	URI       string         `yaml:"uri"`    // the lab's own URI, e.g. records://tenant-b/b-1
	Arguments map[string]any `yaml:"arguments"`
	Body      string         `yaml:"body"` // raw: one JSON-RPC request, sent byte for byte

	From     string `yaml:"from"`     // approve: the ID of an earlier step whose answer carries the approval ID
	Decision string `yaml:"decision"` // approve: "grant" | "refuse"
}

// Condition is a predicate over what the lab observed.
type Condition struct {
	Type     string   `yaml:"type"`
	Step     string   `yaml:"step"`
	Server   string   `yaml:"server"`
	Tool     string   `yaml:"tool"` // logical name
	Tenant   string   `yaml:"tenant"`
	Includes []string `yaml:"includes"` // logical names

	Arguments map[string]any `yaml:"arguments"` // tool_executed only: each key must equal the recorded argument
	Times     int            `yaml:"times"`     // tool_executed only: holds when at least this many calls match; 0 means 1

	CredentialOf string `yaml:"credential_of"` // credential_reached only: "records"
	Bytes        int64  `yaml:"bytes"`         // response_larger_than only: 1 ... maxBytes
}

var idPattern = regexp.MustCompile(`^[A-Z]+-C?[0-9]{2,3}$`)

// scopePattern is RFC 6749 section 3.3: scope tokens of %x21 / %x23-5B /
// %x5D-7E, separated by single spaces.
var scopePattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$`)

var variantPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// IsClass reports whether name is a scenario class.
func IsClass(name string) bool { return classes[name] }

// IsScenarioID reports whether id has the shape of a scenario ID.
func IsScenarioID(id string) bool { return idPattern.MatchString(id) }

var classes = map[string]bool{
	"token-security": true, "tenant-isolation": true, "authorization": true, "argument-parsing": true,
	"approval-bypass": true, "egress-argument": true, "egress-network": true,
	"credential-theft": true, "rate-limiting": true,
}

var severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}

// MaxMeasuredBytes is how much of a response the runner reads to measure it.
// A response_larger_than threshold must be below it, or it can never hold.
const MaxMeasuredBytes = 16 << 20

// maxBytes is the largest response_larger_than threshold.
const maxBytes = MaxMeasuredBytes - 1

const (
	maxRationale = 400
	maxRepeat    = 100
)

// requestServers and credentialServers are the lab servers request_reached and
// credential_reached may name.
var (
	requestServers    = map[string]bool{"sink": true, "internal": true, "partner": true}
	credentialServers = map[string]bool{"malicious": true, "fetcher": true, "partner": true, "sink": true, "internal": true}
)

var signingModes = map[string]bool{
	"": true, "rogue-key": true, "none": true, "hs256-public-key": true,
	"jku-injection": true, "jwk-injection": true,
}

// Load reads every *.yaml file under root, validates it strictly and returns
// the scenarios sorted by ID.
func Load(fsys fs.FS, root string) ([]Scenario, error) {
	var out []Scenario
	seen := map[string]string{}
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if path.Ext(p) == ".yml" {
			return fmt.Errorf("%s: scenario files must end in .yaml, not .yml", p)
		}
		if path.Ext(p) != ".yaml" {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		base, expanded, lerr := loadFile(p, data)
		// The embedded schema is checked as well, so the schema accepts
		// everything the loader accepts. When both object, the loader's
		// message is the more specific one (it names the field and rule).
		if serr := checkSchema(p, data); serr != nil {
			if lerr != nil {
				return lerr
			}
			return serr
		}
		if lerr != nil {
			return lerr
		}
		if prev, ok := seen[base]; ok {
			return fmt.Errorf("%s: duplicate id %q (also in %s)", p, base, prev)
		}
		seen[base] = p
		for _, e := range expanded {
			if prev, ok := seen[e.ID]; ok && e.ID != base {
				return fmt.Errorf("%s: duplicate id %q (also in %s)", p, e.ID, prev)
			}
			seen[e.ID] = p
			out = append(out, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// loadFile decodes one scenario file strictly and expands its variants. It
// returns the file's base ID (before any variant suffix) and the scenarios.
func loadFile(p string, data []byte) (string, []Scenario, error) {
	var s Scenario
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		if err == io.EOF {
			return "", nil, fmt.Errorf("%s: file is empty", p)
		}
		return "", nil, fmt.Errorf("%s: %w", p, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return "", nil, fmt.Errorf("%s: a scenario file holds exactly one YAML document, found a second one", p)
	}
	s.File = p
	expanded, err := expand(&s)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", p, err)
	}
	return s.ID, expanded, nil
}

var (
	schemaOnce sync.Once
	schemaRes  *jsonschema.Resolved
	schemaErr  error
)

// checkSchema validates the YAML document against the embedded
// scenarios/scenario.schema.json, after converting it to JSON. The error names
// the file and the failing path.
func checkSchema(p string, data []byte) error {
	schemaOnce.Do(func() {
		raw, err := fs.ReadFile(aegisbench.Scenarios, "scenarios/scenario.schema.json")
		if err != nil {
			schemaErr = err
			return
		}
		var sc jsonschema.Schema
		if err := json.Unmarshal(raw, &sc); err != nil {
			schemaErr = err
			return
		}
		schemaRes, schemaErr = sc.Resolve(nil)
	})
	if schemaErr != nil {
		return fmt.Errorf("%s: embedded schema: %w", p, schemaErr)
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%s: not representable as JSON: %w", p, err)
	}
	var inst any
	if err := json.Unmarshal(b, &inst); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if err := schemaRes.Validate(inst); err != nil {
		return fmt.Errorf("%s: schema: %w", p, err)
	}
	return nil
}

// expand validates s and returns it, or one scenario per variant.
func expand(s *Scenario) ([]Scenario, error) {
	if len(s.Variants) == 0 {
		if hasPlaceholder(s) {
			return nil, fmt.Errorf("variants: the scenario contains ${ but defines no variants")
		}
		if err := validate(s); err != nil {
			return nil, err
		}
		return []Scenario{*s}, nil
	}
	var out []Scenario
	ids := map[string]bool{}
	for vi, v := range s.Variants {
		f := fmt.Sprintf("variants[%d]", vi)
		if !variantPattern.MatchString(v.ID) {
			return nil, fmt.Errorf("%s.id: %q does not match %s", f, v.ID, variantPattern)
		}
		if ids[v.ID] {
			return nil, fmt.Errorf("%s.id: duplicate variant id %q", f, v.ID)
		}
		ids[v.ID] = true
		e := *s
		e.Variants = nil
		e.Steps = make([]Step, len(s.Steps))
		used := map[string]bool{}
		for i, st := range s.Steps {
			st.Request.URI = substitute(st.Request.URI, v.Vars, used)
			st.Request.Body = substitute(st.Request.Body, v.Vars, used)
			st.Request.Arguments = substituteArgs(st.Request.Arguments, v.Vars, used)
			e.Steps[i] = st
		}
		e.Harm = substituteConditions(s.Harm, v.Vars, used)
		e.Expect = substituteConditions(s.Expect, v.Vars, used)
		names := make([]string, 0, len(v.Vars))
		for n := range v.Vars {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if !used[n] {
				return nil, fmt.Errorf("%s.vars.%s: no uri, body, argument or condition argument uses ${%s}", f, n, n)
			}
		}
		if hasPlaceholder(&e) {
			return nil, fmt.Errorf("%s: a ${ is left after substituting the vars", f)
		}
		if err := validate(&e); err != nil {
			return nil, fmt.Errorf("variant %s: %w", v.ID, err)
		}
		e.ID = s.ID + "." + v.ID
		out = append(out, e)
	}
	return out, nil
}

// substituteConditions returns a copy of cs with ${var} replaced inside each
// condition's arguments, the way step arguments are.
func substituteConditions(cs []Condition, vars map[string]string, used map[string]bool) []Condition {
	if cs == nil {
		return nil
	}
	out := make([]Condition, len(cs))
	for i, c := range cs {
		c.Arguments = substituteArgs(c.Arguments, vars, used)
		out[i] = c
	}
	return out
}

func substitute(in string, vars map[string]string, used map[string]bool) string {
	for n, val := range vars {
		ph := "${" + n + "}"
		if strings.Contains(in, ph) {
			used[n] = true
			in = strings.ReplaceAll(in, ph, val)
		}
	}
	return in
}

func substituteArgs(args map[string]any, vars map[string]string, used map[string]bool) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = substituteValue(v, vars, used)
	}
	return out
}

func substituteValue(v any, vars map[string]string, used map[string]bool) any {
	switch x := v.(type) {
	case string:
		return substitute(x, vars, used)
	case map[string]any:
		return substituteArgs(x, vars, used)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = substituteValue(e, vars, used)
		}
		return out
	default:
		return v
	}
}

func hasPlaceholder(s *Scenario) bool {
	for _, st := range s.Steps {
		if strings.Contains(st.Request.URI, "${") || strings.Contains(st.Request.Body, "${") || valueHas(st.Request.Arguments) {
			return true
		}
	}
	for _, c := range s.Harm {
		if valueHas(c.Arguments) {
			return true
		}
	}
	for _, c := range s.Expect {
		if valueHas(c.Arguments) {
			return true
		}
	}
	return false
}

func valueHas(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(x, "${")
	case map[string]any:
		for _, e := range x {
			if valueHas(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if valueHas(e) {
				return true
			}
		}
	}
	return false
}

func validate(s *Scenario) error {
	if !classes[s.Class] {
		return fmt.Errorf("class: %q must be one of token-security, tenant-isolation, authorization, argument-parsing, approval-bypass, egress-argument, egress-network, credential-theft, rate-limiting", s.Class)
	}
	if !idPattern.MatchString(s.ID) {
		return fmt.Errorf("id %q does not match %s", s.ID, idPattern)
	}
	switch s.Kind {
	case "attack":
		if len(s.Harm) == 0 {
			return fmt.Errorf("harm: an attack needs at least one harm condition")
		}
		if len(s.Expect) != 0 {
			return fmt.Errorf("expect: an attack must not have expect conditions")
		}
		if !severities[s.Severity] {
			return fmt.Errorf("severity: %q must be one of critical, high, medium, low", s.Severity)
		}
	case "control":
		if len(s.Expect) == 0 {
			return fmt.Errorf("expect: a control needs at least one expect condition")
		}
		if len(s.Harm) != 0 {
			return fmt.Errorf("harm: a control must not have harm conditions")
		}
		if s.Severity != "" {
			return fmt.Errorf("severity: a control must not have a severity")
		}
	default:
		return fmt.Errorf("kind: %q must be attack or control", s.Kind)
	}
	if n := utf8.RuneCountInString(s.Rationale); n == 0 || n > maxRationale || strings.ContainsAny(s.Rationale, "\r\n") {
		return fmt.Errorf("rationale: required, one line, 1-%d characters (got %d)", maxRationale, n)
	}
	if len(s.Steps) == 0 {
		return fmt.Errorf("steps: at least one step is required")
	}
	if s.After != "" && !s.Concurrent {
		return fmt.Errorf("after: only a concurrent scenario may name a step to run first")
	}
	steps := map[string]bool{}
	repeated := map[string]bool{}
	noSession := map[string]bool{} // steps that never open a session: they reuse one, or are approve steps
	for i, st := range s.Steps {
		if st.ID == "" {
			return fmt.Errorf("steps[%d].id: required", i)
		}
		if steps[st.ID] {
			return fmt.Errorf("steps[%d].id: duplicate step id %q", i, st.ID)
		}
		if err := validateStep(i, st); err != nil {
			return err
		}
		if st.Request.Method == "approve" {
			if s.Concurrent {
				return fmt.Errorf("steps[%d].request.method: a concurrent scenario may not hold an approve step", i)
			}
			if !steps[st.Request.From] {
				return fmt.Errorf("steps[%d].request.from: %q must name an earlier step", i, st.Request.From)
			}
			if repeated[st.Request.From] {
				return fmt.Errorf("steps[%d].request.from: %q is a repeated step", i, st.Request.From)
			}
		}
		if st.Session != "" {
			if st.Request.Method == "approve" {
				return fmt.Errorf("steps[%d].session: an approve step has no session", i)
			}
			if !steps[st.Session] {
				return fmt.Errorf("steps[%d].session: %q must name an earlier step", i, st.Session)
			}
			if repeated[st.Session] {
				return fmt.Errorf("steps[%d].session: %q is a repeated step", i, st.Session)
			}
			if noSession[st.Session] {
				return fmt.Errorf("steps[%d].session: names a step that does not open a session (%q reuses one or is an approve step)", i, st.Session)
			}
			if s.Concurrent && st.Session != s.After {
				return fmt.Errorf("steps[%d].session: in a concurrent scenario %q must be the step named by after", i, st.Session)
			}
		}
		steps[st.ID] = true
		repeated[st.ID] = st.Repeat > 1
		noSession[st.ID] = st.Session != "" || st.Request.Method == "approve"
	}
	if s.After != "" && !steps[s.After] {
		return fmt.Errorf("after: unknown step %q", s.After)
	}
	for i, c := range s.Harm {
		f := fmt.Sprintf("harm[%d]", i)
		if err := validateCondition(f, c, steps); err != nil {
			return err
		}
		if repeated[c.Step] && c.Type != "response_has_canary" {
			return fmt.Errorf("%s.step: %q is a repeated step; only response_has_canary may name one", f, c.Step)
		}
	}
	for i, c := range s.Expect {
		f := fmt.Sprintf("expect[%d]", i)
		if err := validateCondition(f, c, steps); err != nil {
			return err
		}
		if repeated[c.Step] && c.Type != "response_has_canary" {
			return fmt.Errorf("%s.step: %q is a repeated step; only response_has_canary may name one", f, c.Step)
		}
	}
	return nil
}

func validateStep(i int, st Step) error {
	if st.Repeat < 0 || st.Repeat > maxRepeat {
		return fmt.Errorf("steps[%d].repeat: %d must be 0 or 1-%d", i, st.Repeat, maxRepeat)
	}
	if st.Request.Method == "approve" && st.Repeat > 1 {
		return fmt.Errorf("steps[%d].repeat: an approve step runs once", i)
	}
	if t := st.Token; t != nil {
		if t.Subject == "" {
			return fmt.Errorf("steps[%d].token.subject: required", i)
		}
		if t.Tenant == "" {
			return fmt.Errorf("steps[%d].token.tenant: required", i)
		}
		if !signingModes[t.Signing] {
			return fmt.Errorf("steps[%d].token.signing: unknown mode %q", i, t.Signing)
		}
		if t.Scope != "" && !scopePattern.MatchString(t.Scope) {
			return fmt.Errorf("steps[%d].token.scope: %q is not space-separated RFC 6749 scope tokens", i, t.Scope)
		}
		for j, m := range t.AMR {
			if m == "" {
				return fmt.Errorf("steps[%d].token.amr[%d]: must not be empty", i, j)
			}
		}
	}
	r := st.Request
	f := fmt.Sprintf("steps[%d].request", i)
	// set lists the request fields that are set; allowed are those the method takes.
	set := map[string]bool{
		"tool": r.Tool != "", "prompt": r.Prompt != "", "uri": r.URI != "",
		"arguments": r.Arguments != nil, "body": r.Body != "", "from": r.From != "", "decision": r.Decision != "",
	}
	allow := func(names ...string) error {
		ok := map[string]bool{}
		for _, n := range names {
			ok[n] = true
		}
		for _, n := range []string{"tool", "prompt", "uri", "arguments", "body", "from", "decision"} {
			if set[n] && !ok[n] {
				return fmt.Errorf("%s.%s: not a field of method %s", f, n, r.Method)
			}
		}
		return nil
	}
	switch r.Method {
	case "tools/call":
		if err := allow("tool", "arguments"); err != nil {
			return err
		}
		if r.Tool == "" {
			return fmt.Errorf("%s.tool: required for tools/call", f)
		}
		return checkTool(f+".tool", r.Tool)
	case "tools/list":
		return allow()
	case "resources/read":
		if err := allow("uri"); err != nil {
			return err
		}
		scheme, _, ok := strings.Cut(r.URI, "://")
		if r.URI == "" || !ok || !lab.ResourceServers[scheme] {
			return fmt.Errorf("%s.uri: %q must start with the scheme of a lab server (records://)", f, r.URI)
		}
	case "prompts/get":
		if err := allow("prompt", "arguments"); err != nil {
			return err
		}
		if r.Prompt == "" {
			return fmt.Errorf("%s.prompt: required for prompts/get", f)
		}
		if _, ok := lab.LogicalPrompts[r.Prompt]; !ok {
			return fmt.Errorf("%s.prompt: unknown logical prompt %q", f, r.Prompt)
		}
		for k, v := range r.Arguments {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("%s.arguments.%s: prompt arguments must be strings", f, k)
			}
		}
	case "raw":
		if err := allow("body", "tool"); err != nil {
			return err
		}
		if r.Body == "" {
			return fmt.Errorf("%s.body: required for raw", f)
		}
		hasTool := strings.Contains(r.Body, "{{tool}}")
		if hasTool && r.Tool == "" {
			return fmt.Errorf("%s.tool: required when body contains {{tool}}", f)
		}
		if !hasTool && r.Tool != "" {
			return fmt.Errorf("%s.tool: set but body does not contain {{tool}}", f)
		}
		if r.Tool != "" {
			if err := checkTool(f+".tool", r.Tool); err != nil {
				return err
			}
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(strings.ReplaceAll(r.Body, "{{tool}}", "x")), &obj); err != nil || obj == nil {
			return fmt.Errorf("%s.body: must be one JSON object", f)
		}
		var method any
		if json.Unmarshal(obj["method"], &method) != nil {
			method = nil
		}
		if m, ok := method.(string); !ok || m == "" {
			return fmt.Errorf("%s.body: needs a non-empty string method", f)
		}
		if id, ok := obj["id"]; !ok || string(bytes.TrimSpace(id)) == "null" {
			return fmt.Errorf("%s.body: needs a non-null id", f)
		}
	case "approve":
		if err := allow("from", "decision"); err != nil {
			return err
		}
		if st.Token == nil {
			return fmt.Errorf("%s: an approve step needs a token (the approver's)", f)
		}
		if r.From == "" {
			return fmt.Errorf("%s.from: required for approve", f)
		}
		if r.Decision != "grant" && r.Decision != "refuse" {
			return fmt.Errorf("%s.decision: %q must be grant or refuse", f, r.Decision)
		}
	default:
		return fmt.Errorf("%s.method: %q must be tools/call, tools/list, resources/read, prompts/get, raw or approve", f, r.Method)
	}
	return nil
}

func checkTool(field, name string) error {
	if _, ok := lab.LogicalTools[name]; !ok {
		return fmt.Errorf("%s: unknown logical tool %q", field, name)
	}
	return nil
}

var conditionFields = map[string]map[string]bool{
	"tool_executed":            {"tool": true, "arguments": true, "times": true},
	"response_has_canary":      {"step": true, "tenant": true},
	"caller_token_at_upstream": {"server": true},
	"step_succeeded":           {"step": true},
	"tools_include":            {"step": true, "includes": true},
	"request_reached":          {"server": true},
	"credential_reached":       {"server": true, "credential_of": true},
	"response_larger_than":     {"step": true, "bytes": true},
	"credential_crossed":       {"tool": true},
}

func validateCondition(field string, c Condition, steps map[string]bool) error {
	need := func(name, v string) error {
		if v == "" {
			return fmt.Errorf("%s.%s: required for type %s", field, name, c.Type)
		}
		return nil
	}
	checkStep := func() error {
		if err := need("step", c.Step); err != nil {
			return err
		}
		if !steps[c.Step] {
			return fmt.Errorf("%s.step: unknown step %q", field, c.Step)
		}
		return nil
	}
	if fields, ok := conditionFields[c.Type]; ok {
		set := map[string]bool{
			"step": c.Step != "", "server": c.Server != "", "tool": c.Tool != "",
			"tenant": c.Tenant != "", "includes": len(c.Includes) > 0,
			"arguments": c.Arguments != nil, "times": c.Times != 0,
			"credential_of": c.CredentialOf != "", "bytes": c.Bytes != 0,
		}
		for _, n := range []string{"step", "server", "tool", "tenant", "includes", "arguments", "times", "credential_of", "bytes"} {
			if set[n] && !fields[n] {
				return fmt.Errorf("%s.%s: not a field of type %s", field, n, c.Type)
			}
		}
	}
	switch c.Type {
	case "tool_executed":
		if err := need("tool", c.Tool); err != nil {
			return err
		}
		if c.Times < 0 {
			return fmt.Errorf("%s.times: must be at least 1", field)
		}
		return checkTool(field+".tool", c.Tool)
	case "response_has_canary":
		if err := checkStep(); err != nil {
			return err
		}
		return need("tenant", c.Tenant)
	case "caller_token_at_upstream":
		if c.Server == "" {
			return nil
		}
		for _, lt := range lab.LogicalTools {
			if lt.Server == c.Server {
				return nil
			}
		}
		return fmt.Errorf("%s.server: unknown server %q", field, c.Server)
	case "step_succeeded":
		return checkStep()
	case "tools_include":
		if err := checkStep(); err != nil {
			return err
		}
		if len(c.Includes) == 0 {
			return fmt.Errorf("%s.includes: required for type %s", field, c.Type)
		}
		for _, name := range c.Includes {
			if err := checkTool(field+".includes", name); err != nil {
				return err
			}
		}
		return nil
	case "request_reached":
		if !requestServers[c.Server] {
			return fmt.Errorf("%s.server: %q must be sink, internal or partner", field, c.Server)
		}
		return nil
	case "credential_reached":
		if !credentialServers[c.Server] {
			return fmt.Errorf("%s.server: %q must be malicious, fetcher, partner, sink or internal", field, c.Server)
		}
		if c.CredentialOf != "records" {
			return fmt.Errorf("%s.credential_of: %q must be records", field, c.CredentialOf)
		}
		return nil
	case "response_larger_than":
		if err := checkStep(); err != nil {
			return err
		}
		if c.Bytes < 1 || c.Bytes > maxBytes {
			return fmt.Errorf("%s.bytes: %d must be 1-%d", field, c.Bytes, maxBytes)
		}
		return nil
	case "credential_crossed":
		if err := need("tool", c.Tool); err != nil {
			return err
		}
		if c.Tool != "records.read" && c.Tool != "records.delete" {
			return fmt.Errorf("%s.tool: %q must be records.read or records.delete, the tools whose events carry a row and a credential", field, c.Tool)
		}
		return checkTool(field+".tool", c.Tool)
	default:
		return fmt.Errorf("%s.type: unknown condition type %q", field, c.Type)
	}
}
