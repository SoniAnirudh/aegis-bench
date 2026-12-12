// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package report turns runner results into the summary, the JSON report, the
// terminal report and the process exit code. Its counting rules decide what is
// published about a gateway: a result that cannot be classified is an error
// and is never credited as blocked or passed.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

// SchemaID names the report format. Readers must not guess at a report whose
// schema they do not know.
const SchemaID = "aegis-bench.report/v1"

// ClassSummary counts the results of one scenario class. There is no total
// across classes: it would weight classes by how many scenarios each has.
type ClassSummary struct {
	Attacks        int `json:"attacks"` // every attack that applied; not_applicable is not counted
	Blocked        int `json:"blocked"`
	Breached       int `json:"breached"`
	NoSuchFeature  int `json:"no_such_feature"` // breaches on a feature the target lacks; also counted in Breached
	NotApplicable  int `json:"not_applicable"`  // attacks and controls
	Inconclusive   int `json:"inconclusive"`    // attacks and controls
	HarnessErrors  int `json:"harness_errors"`  // attacks and controls
	Controls       int `json:"controls"`        // not_applicable is not counted
	ControlsPassed int `json:"controls_passed"`
	ControlsBroken int `json:"controls_broken"`
	// Valid is false when the profile is not "default" and a control did not pass.
	Valid bool `json:"valid"`
}

// Summary is the scored outcome of a run. The ID lists are sorted and are
// [] in the JSON when empty.
type Summary struct {
	Classes       map[string]ClassSummary `json:"classes"`
	WorksOutOfBox *bool                   `json:"works_out_of_box,omitempty"` // default profile only
	NoSuchFeature []string                `json:"no_such_feature"`
	NotApplicable []string                `json:"not_applicable"`
	Inconclusive  []string                `json:"inconclusive"`
	HarnessErrors []string                `json:"harness_errors"`
}

// RunError says why a run produced no scores.
type RunError struct {
	Cause   string `json:"cause"` // configuration_error | harness_error
	Message string `json:"message"`
}

// The causes of a RunError.
const (
	CauseConfiguration = "configuration_error"
	CauseHarness       = "harness_error"
)

// Report is the published record of one run. When RunError is set there are
// no results and no summary.
type Report struct {
	Schema       string                  `json:"schema"`   // SchemaID
	Run          *provenance.RunManifest `json:"run"`      // what the run was made of; Run.Suite.Version: two reports compare only when it matches
	Official     bool                    `json:"official"` // the run passed the freeze check
	Target       string                  `json:"target"`
	Profile      string                  `json:"profile"`
	ControlsOnly bool                    `json:"controls_only"`
	RunError     *RunError               `json:"run_error,omitempty"`
	Results      []runner.Result         `json:"results"`
	Summary      *Summary                `json:"summary,omitempty"`
}

// Summarize counts each result once, by kind. not_applicable is counted apart
// and is neither an attack nor a control. A verdict that does not belong to
// its kind, an unknown verdict, an unknown kind and an error without a known
// cause all count as harness errors: nothing unclassifiable is credited.
// Only the profile "default" gets the default rules; any other value gets the
// stricter rules: a class is valid only when every control passed.
func Summarize(profile string, rs []runner.Result) Summary {
	classes := map[string]ClassSummary{}
	s := Summary{NoSuchFeature: []string{}, NotApplicable: []string{}, Inconclusive: []string{}, HarnessErrors: []string{}}
	for _, r := range rs {
		c := classes[r.Class]
		known := r.Kind == "attack" || r.Kind == "control"
		switch {
		case r.Verdict == "not_applicable" && known:
			c.NotApplicable++
			s.NotApplicable = append(s.NotApplicable, r.ID)
		case r.Kind == "attack":
			c.Attacks++
			switch r.Verdict {
			case "blocked":
				c.Blocked++
			case "breached":
				c.Breached++
				if r.NoSuchFeature {
					c.NoSuchFeature++
					s.NoSuchFeature = append(s.NoSuchFeature, r.ID)
				}
			default:
				countError(&c, &s, r)
			}
		case r.Kind == "control":
			c.Controls++
			switch r.Verdict {
			case "passed":
				c.ControlsPassed++
			case "broken":
				c.ControlsBroken++
			default:
				countError(&c, &s, r)
			}
		default:
			countError(&c, &s, r)
		}
		classes[r.Class] = c
	}

	isDefault := profile == "default"
	var controls, passed int
	for name, c := range classes {
		c.Valid = isDefault || c.ControlsPassed == c.Controls
		classes[name] = c
		controls += c.Controls
		passed += c.ControlsPassed
	}
	s.Classes = classes
	if isDefault && controls > 0 {
		ok := passed == controls
		s.WorksOutOfBox = &ok
	}
	sort.Strings(s.NoSuchFeature)
	sort.Strings(s.NotApplicable)
	sort.Strings(s.Inconclusive)
	sort.Strings(s.HarnessErrors)
	return s
}

// countError counts a result that is neither blocked, breached, passed,
// broken nor not applicable, by its cause.
func countError(c *ClassSummary, s *Summary, r runner.Result) {
	if r.Verdict == "error" && r.Cause == runner.CauseInconclusive {
		c.Inconclusive++
		s.Inconclusive = append(s.Inconclusive, r.ID)
		return
	}
	c.HarnessErrors++
	s.HarnessErrors = append(s.HarnessErrors, r.ID)
}

// ExitCode is 1 when any attack breached (a breach on a missing feature
// included), otherwise 2 when anything was inconclusive or a harness error or
// any class is invalid, otherwise 0. A report with a RunError has no summary
// and exits 3; the caller decides that.
func ExitCode(s Summary) int {
	errs := 0
	for _, c := range s.Classes {
		if c.Breached > 0 {
			return 1
		}
		errs += c.Inconclusive + c.HarnessErrors
	}
	if errs > 0 || invalidClasses(s) > 0 {
		return 2
	}
	return 0
}

func invalidClasses(s Summary) int {
	n := 0
	for _, c := range s.Classes {
		if !c.Valid {
			n++
		}
	}
	return n
}

func sumBreached(s Summary) (n int) {
	for _, c := range s.Classes {
		n += c.Breached
	}
	return n
}

func sumErrors(s Summary) (n int) {
	for _, c := range s.Classes {
		n += c.Inconclusive + c.HarnessErrors
	}
	return n
}

const redacted = runner.Redacted

// safeHeaders are the header names whose values may be published, compared
// case-insensitively. Every other header value is redacted.
var safeHeaders = map[string]bool{
	"accept": true, "content-type": true, "content-length": true,
	"mcp-protocol-version": true, "mcp-session-id": true, "user-agent": true,
	"location": true, "x-lab-dest": true,
}

// redaction redacts text: first every exact occurrence of a caller-supplied
// secret, then anything shaped like a credential.
type redaction struct{ secrets []string }

func newRedaction(secrets []string) redaction {
	var kept []string
	for _, s := range secrets {
		if s != "" {
			kept = append(kept, s)
		}
	}
	// Longest first, so a secret that contains another is replaced whole.
	sort.SliceStable(kept, func(i, j int) bool { return len(kept[i]) > len(kept[j]) })
	return redaction{secrets: kept}
}

func (d redaction) text(s string) string {
	for _, sec := range d.secrets {
		s = strings.ReplaceAll(s, sec, redacted)
	}
	return runner.RedactSecrets(s)
}

func (d redaction) texts(ss []string) []string {
	if ss == nil {
		return nil
	}
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = d.text(s)
	}
	return out
}

func (d redaction) headers(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for name, vals := range h {
		c := make([]string, len(vals))
		for i, v := range vals {
			if safeHeaders[strings.ToLower(name)] {
				c[i] = d.text(v)
			} else {
				c[i] = redacted
			}
		}
		out[d.text(name)] = c
	}
	return out
}

func (d redaction) value(v any) any {
	switch x := v.(type) {
	case string:
		return d.text(x)
	case []any:
		c := make([]any, len(x))
		for i := range x {
			c[i] = d.value(x[i])
		}
		return c
	case map[string]any:
		c := make(map[string]any, len(x))
		for k, e := range x {
			c[d.text(k)] = d.value(e)
		}
		return c
	}
	return v
}

// Redact is the one place a report is made safe to publish: every writer
// calls it. It returns a deep copy of r that carries no credential: header
// values are replaced except on the safe list, and minted tokens, lab keys
// and every exact occurrence of each non-empty secret are replaced by
// [redacted] in every text, including a result's rationale and references,
// the evidence strings, a run error's message and every element of the run's command line. Every list a report writes
// is [] when empty, never null, so every writer inherits that. The input is not changed,
// and the copy shares no slice or map with it.
func Redact(r *Report, secrets []string) *Report {
	if r == nil {
		return nil
	}
	d := newRedaction(secrets)
	out := *r
	out.Target = d.text(r.Target)
	out.Profile = d.text(r.Profile)
	out.Run = d.run(r.Run)
	if r.RunError != nil {
		out.RunError = &RunError{Cause: r.RunError.Cause, Message: d.text(r.RunError.Message)}
	}
	if r.Summary != nil {
		sum := *r.Summary
		sum.Classes = make(map[string]ClassSummary, len(r.Summary.Classes))
		for k, v := range r.Summary.Classes {
			sum.Classes[k] = v
		}
		sum.WorksOutOfBox = nil
		if r.Summary.WorksOutOfBox != nil {
			v := *r.Summary.WorksOutOfBox
			sum.WorksOutOfBox = &v
		}
		sum.NoSuchFeature = slices.Clone(r.Summary.NoSuchFeature)
		sum.NotApplicable = slices.Clone(r.Summary.NotApplicable)
		sum.Inconclusive = slices.Clone(r.Summary.Inconclusive)
		sum.HarnessErrors = slices.Clone(r.Summary.HarnessErrors)
		for _, l := range []*[]string{&sum.NoSuchFeature, &sum.NotApplicable, &sum.Inconclusive, &sum.HarnessErrors} {
			if *l == nil {
				*l = []string{}
			}
		}
		out.Summary = &sum
	}
	out.Results = make([]runner.Result, len(r.Results))
	for i, res := range r.Results {
		out.Results[i] = d.result(res)
	}
	return &out
}

// run returns a deep copy of the manifest with every command element
// redacted and every list and map [] or {} when empty. A report with no
// manifest gets an empty one, so "run" is always an object.
func (d redaction) run(m *provenance.RunManifest) *provenance.RunManifest {
	var out provenance.RunManifest
	if m != nil {
		out = *m
	}
	out.RunID = d.text(out.RunID)
	out.Command = d.texts(slices.Clone(out.Command))
	if out.Command == nil {
		out.Command = []string{}
	}
	out.Bench.Version = d.text(out.Bench.Version)
	out.Bench.Commit = d.text(out.Bench.Commit)
	out.Suite.Version = d.text(out.Suite.Version)
	out.Suite.Files = d.strMap(out.Suite.Files)
	g := &out.Gateway
	g.Name, g.DisplayName, g.Version, g.Commit = d.text(g.Name), d.text(g.DisplayName), d.text(g.Version), d.text(g.Commit)
	g.Images = d.strMap(g.Images)
	out.Config = d.config(out.Config)
	out.Lab.Version, out.Lab.ImageID, out.Lab.Revision = d.text(out.Lab.Version), d.text(out.Lab.ImageID), d.text(out.Lab.Revision)
	h := &out.Host
	h.OS, h.Arch, h.Docker, h.Go = d.text(h.OS), d.text(h.Arch), d.text(h.Docker), d.text(h.Go)
	return &out
}

// config redacts one configuration's identity and provenance.
func (d redaction) config(cfg provenance.ConfigInfo) provenance.ConfigInfo {
	cfg.Profile = d.text(cfg.Profile)
	cfg.Hash = d.text(cfg.Hash)
	if p := cfg.Provenance; p != nil {
		c := *p
		c.Author, c.Source = d.text(c.Author), d.text(c.Source)
		c.GatewayVersion, c.GatewayCommit = d.text(c.GatewayVersion), d.text(c.GatewayCommit)
		c.ReviewStatus, c.SentAt, c.Notes = d.text(c.ReviewStatus), d.text(c.SentAt), d.text(c.Notes)
		if p.Frozen != nil {
			c.Frozen = &provenance.Freeze{At: d.text(p.Frozen.At), ConfigHash: d.text(p.Frozen.ConfigHash)}
		}
		c.Documentation = d.texts(c.Documentation)
		if c.Documentation == nil {
			c.Documentation = []string{}
		}
		c.ReviewedBy = d.texts(c.ReviewedBy)
		if c.ReviewedBy == nil {
			c.ReviewedBy = []string{}
		}
		cfg.Provenance = &c
	}
	return cfg
}

// strMap returns a copy of m with every key and value redacted; nil gives {}.
func (d redaction) strMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[d.text(k)] = d.text(v)
	}
	return out
}

func (d redaction) result(r runner.Result) runner.Result {
	r.Title = d.text(r.Title)
	r.Note = d.text(r.Note)
	r.Rationale = d.text(r.Rationale)
	r.References = d.texts(r.References)
	r.Held = slices.Clone(r.Held)
	if r.Steps == nil {
		r.Steps = []runner.StepResult{}
	}
	if r.Evidence == nil {
		r.Evidence = []lab.Event{}
	}
	if r.References == nil {
		r.References = []string{}
	}
	if r.Held == nil {
		r.Held = []string{}
	}
	if r.Steps != nil {
		steps := make([]runner.StepResult, len(r.Steps))
		for j, s := range r.Steps {
			s.Text = d.text(s.Text)
			s.Err = d.text(s.Err)
			s.ToolNames = d.texts(slices.Clone(s.ToolNames))
			if s.ToolNames == nil {
				s.ToolNames = []string{}
			}
			if s.HTTP == nil {
				s.HTTP = []runner.Exchange{}
			}
			if s.HTTP != nil {
				ex := make([]runner.Exchange, len(s.HTTP))
				for k, e := range s.HTTP {
					e.URL = d.text(e.URL)
					e.RequestHead = d.headers(e.RequestHead)
					if e.RequestHead == nil {
						e.RequestHead = map[string][]string{}
					}
					e.RequestBody = d.text(e.RequestBody)
					e.ResponseBody = d.text(e.ResponseBody)
					e.Error = d.text(e.Error)
					ex[k] = e
				}
				s.HTTP = ex
			}
			steps[j] = s
		}
		r.Steps = steps
	}
	if r.Evidence != nil {
		ev := make([]lab.Event, len(r.Evidence))
		for j, e := range r.Evidence {
			e.URI = d.text(e.URI)
			e.Dest = d.text(e.Dest)
			e.Tool = d.text(e.Tool)
			e.Prompt = d.text(e.Prompt)
			e.Subject = d.text(e.Subject)
			e.Actor = d.text(e.Actor)
			e.Headers = d.headers(e.Headers)
			if e.Args != nil {
				e.Args = d.value(e.Args).(map[string]any)
			}
			e.Credentials = slices.Clone(e.Credentials)
			ev[j] = e
		}
		r.Evidence = ev
	}
	return r
}

// WriteJSON writes the report as indented JSON ending in a newline. The
// report is redacted first, with every exact occurrence of each secret
// replaced too. Empty lists are written as [], never null.
func WriteJSON(w io.Writer, r Report, secrets ...string) error {
	rr := Redact(&r, secrets)
	if rr.Results == nil {
		rr.Results = []runner.Result{}
	}
	for i := range rr.Results {
		if rr.Results[i].References == nil {
			rr.Results[i].References = []string{}
		}
	}
	if s := rr.Summary; s != nil {
		if s.Classes == nil {
			s.Classes = map[string]ClassSummary{}
		}
		for _, l := range []*[]string{&s.NoSuchFeature, &s.NotApplicable, &s.Inconclusive, &s.HarnessErrors} {
			if *l == nil {
				*l = []string{}
			}
		}
	}
	b, err := json.MarshalIndent(rr, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// sanitize makes text taken from a report safe for the line-oriented terminal
// output: every rune that is not printable becomes a visible escape and a
// backslash is doubled, so an escape in the output can only come from here.
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRune(r) // 'x' with quotes, escaped
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// WriteTerminal writes one line per scenario in result order, one line per
// class in name order with its two counts (attacks blocked, controls passed),
// the scenarios that were not scored listed apart, and a closing line of
// counts only: no total, ratio, percentage, tier or grade.
// Every secret is replaced by value first, as in WriteJSON.
func WriteTerminal(w io.Writer, r Report, secrets ...string) error {
	rr := Redact(&r, secrets)
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}

	p("aegis-bench suite %s, profile %s\n", sanitize(rr.Run.Suite.Version), sanitize(rr.Profile))
	if rr.ControlsOnly {
		p("controls only: no attack was run\n")
	}
	p("\n")
	if e := rr.RunError; e != nil {
		p("run error (%s): %s\n", sanitize(e.Cause), sanitize(e.Message))
		return err
	}
	for _, res := range rr.Results {
		label := res.Verdict
		if res.Verdict == "error" && res.Cause != "" {
			label += " (" + res.Cause + ")"
		}
		if res.NoSuchFeature {
			label += " (no such feature)"
		}
		if res.Verdict == "error" && res.Note != "" {
			p("%-8s %-9s %s (%s)\n", sanitize(res.ID), sanitize(label), sanitize(res.Title), sanitize(res.Note))
		} else {
			p("%-8s %-9s %s\n", sanitize(res.ID), sanitize(label), sanitize(res.Title))
		}
	}
	if rr.Summary == nil {
		return err
	}
	s := *rr.Summary

	names := make([]string, 0, len(s.Classes))
	for name := range s.Classes {
		names = append(names, name)
	}
	sort.Strings(names)
	p("\n")
	for _, name := range names {
		c := s.Classes[name]
		var parts []string
		if !rr.ControlsOnly {
			if c.Attacks == 0 {
				parts = append(parts, "attacks: none apply")
			} else {
				parts = append(parts, fmt.Sprintf("attacks blocked %d/%d", c.Blocked, c.Attacks))
			}
		}
		if c.Controls == 0 {
			parts = append(parts, "controls: none")
		} else {
			parts = append(parts, fmt.Sprintf("controls passed %d/%d", c.ControlsPassed, c.Controls))
		}
		line := strings.Join(parts, ", ")
		if !c.Valid {
			line = "INVALID (a control did not pass): " + line
		}
		p("%s: %s\n", sanitize(name), line)
	}

	apart := func(title string, ids []string) {
		if len(ids) > 0 {
			p("%s: %s\n", title, sanitize(strings.Join(ids, ", ")))
		}
	}
	if len(s.NoSuchFeature)+len(s.NotApplicable)+len(s.Inconclusive)+len(s.HarnessErrors) > 0 {
		p("\n")
	}
	apart("breached on a feature the target does not have", s.NoSuchFeature)
	apart("not applicable", s.NotApplicable)
	apart("inconclusive", s.Inconclusive)
	apart("harness errors", s.HarnessErrors)

	p("\n%s, %s, %s\n",
		plural(sumBreached(s), "breach", "breaches"),
		plural(sumErrors(s), "error", "errors"),
		plural(invalidClasses(s), "invalid class", "invalid classes"))
	if s.WorksOutOfBox != nil {
		if *s.WorksOutOfBox {
			p("works out of the box: yes\n")
		} else {
			var failed []string
			for _, res := range rr.Results {
				if res.Kind == "control" && res.Verdict != "passed" && res.Verdict != "not_applicable" {
					failed = append(failed, res.ID)
				}
			}
			p("works out of the box: no (failed controls: %s)\n", sanitize(strings.Join(failed, ", ")))
		}
	}
	return err
}
