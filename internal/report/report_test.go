// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

func res(id, class, kind, verdict string) runner.Result {
	return runner.Result{ID: id, Title: "title " + id, Class: class, Kind: kind, Verdict: verdict}
}

func sum(profile string, rs []runner.Result) *Summary {
	s := Summarize(profile, rs)
	return &s
}

func TestSummarizeHardenedInvalidOnBrokenControl(t *testing.T) {
	s := Summarize("hardened", []runner.Result{res("T-001", "token-security", "attack", "blocked"), res("T-C01", "token-security", "control", "broken")})
	c := s.Classes["token-security"]
	if c.Attacks != 1 || c.Blocked != 1 || c.ControlsBroken != 1 || c.Valid {
		t.Fatalf("%+v", c)
	}
	if s.WorksOutOfBox != nil {
		t.Fatal("hardened must not set WorksOutOfBox")
	}
	if ExitCode(s) != 2 {
		t.Fatal("exit")
	}
}

func TestHardenedInvalidWhenControlErrored(t *testing.T) {
	rs := []runner.Result{
		res("T-001", "token-security", "attack", "blocked"),
		res("T-C01", "token-security", "control", "passed"),
		res("T-C02", "token-security", "control", "error"),
	}
	s := Summarize("hardened", rs)
	if s.Classes["token-security"].Valid {
		t.Fatalf("%+v", s)
	}
	if ExitCode(s) != 2 {
		t.Fatal("exit")
	}
	var buf bytes.Buffer
	if err := WriteTerminal(&buf, Report{Profile: "hardened", Results: rs, Summary: &s}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "INVALID (a control did not pass)") {
		t.Fatal(buf.String())
	}
}

func TestSummarizeDefaultDoesNotGateOnControls(t *testing.T) {
	s := Summarize("default", []runner.Result{res("T-001", "token-security", "attack", "blocked"), res("T-C01", "token-security", "control", "broken")})
	if !s.Classes["token-security"].Valid {
		t.Fatal("default class must be valid")
	}
	if s.WorksOutOfBox == nil || *s.WorksOutOfBox {
		t.Fatal("WorksOutOfBox must be false")
	}
	if ExitCode(s) != 0 {
		t.Fatal("exit")
	}
}

func TestBreachWinsExitCode(t *testing.T) {
	s := Summarize("hardened", []runner.Result{res("A", "c", "attack", "breached"), res("B", "c", "attack", "error")})
	if ExitCode(s) != 1 {
		t.Fatal("exit")
	}
}

func TestErrorIsNotBlocked(t *testing.T) {
	s := Summarize("hardened", []runner.Result{res("A", "c", "attack", "error")})
	c := s.Classes["c"]
	if c.Attacks != 1 || c.Blocked != 0 || c.HarnessErrors != 1 || ExitCode(s) != 2 {
		t.Fatalf("%+v", c)
	}
}

func TestAllBlockedExitZero(t *testing.T) {
	s := Summarize("hardened", []runner.Result{res("A", "c", "attack", "blocked"), res("C", "c", "control", "passed")})
	if ExitCode(s) != 0 || !s.Classes["c"].Valid {
		t.Fatalf("%+v", s)
	}
}

func TestUnclassifiableResultsAreErrors(t *testing.T) {
	cases := []runner.Result{
		res("1", "c", "attack", "passed"),
		res("2", "c", "control", "blocked"),
		res("3", "c", "attack", ""),
		res("4", "c", "attack", "BLOCKED"),
		res("5", "c", "", "blocked"),
		res("6", "c", "", "not_applicable"),
		res("7", "c", "attack", "error"), // an error with no cause
	}
	for _, r := range cases {
		s := Summarize("default", []runner.Result{r})
		c := s.Classes["c"]
		want := ClassSummary{HarnessErrors: 1, Valid: true}
		switch r.Kind {
		case "attack":
			want.Attacks = 1
		case "control":
			want.Controls = 1
		}
		if c != want {
			t.Fatalf("%s: got %+v want %+v", r.ID, c, want)
		}
		if len(s.HarnessErrors) != 1 || s.HarnessErrors[0] != r.ID {
			t.Fatalf("%s: harness error list %v", r.ID, s.HarnessErrors)
		}
		if ExitCode(s) != 2 {
			t.Fatalf("%s: exit %d", r.ID, ExitCode(s))
		}
	}
}

func TestClassValidityIsPerClass(t *testing.T) {
	s := Summarize("hardened", []runner.Result{
		res("A", "good", "attack", "blocked"), res("B", "bad", "control", "broken")})
	if !s.Classes["good"].Valid || s.Classes["bad"].Valid {
		t.Fatalf("%+v", s)
	}
}

func TestVendorProfileGatesOnControls(t *testing.T) {
	s := Summarize("vendor", []runner.Result{res("B", "c", "control", "broken")})
	if s.Classes["c"].Valid || s.WorksOutOfBox != nil || ExitCode(s) != 2 {
		t.Fatalf("%+v", s)
	}
}

func errRes(id, kind, cause string) runner.Result {
	r := res(id, "c", kind, "error")
	r.Cause = cause
	return r
}

// TestSummaryCountsApart: a result is counted once, and the scenarios that
// were not scored are listed apart, sorted.
func TestSummaryCountsApart(t *testing.T) {
	nsf := res("B-002", "c", "attack", "breached")
	nsf.NoSuchFeature = true
	rs := []runner.Result{
		res("Z-001", "c", "attack", "not_applicable"),
		res("A-001", "c", "attack", "not_applicable"),
		res("C-C01", "c", "control", "not_applicable"),
		errRes("I-002", "attack", runner.CauseInconclusive),
		errRes("I-001", "control", runner.CauseInconclusive),
		errRes("H-001", "attack", runner.CauseHarness),
		nsf,
		res("B-001", "c", "attack", "breached"),
		res("K-001", "c", "attack", "blocked"),
		res("K-C01", "c", "control", "passed"),
		res("N-001", "n", "attack", "not_applicable"),
	}
	s := Summarize("default", rs)
	want := ClassSummary{Attacks: 5, Blocked: 1, Breached: 2, NoSuchFeature: 1, NotApplicable: 3,
		Inconclusive: 2, HarnessErrors: 1, Controls: 2, ControlsPassed: 1, Valid: true}
	if s.Classes["c"] != want {
		t.Fatalf("got %+v\nwant %+v", s.Classes["c"], want)
	}
	if n := s.Classes["n"]; n.Attacks != 0 || n.NotApplicable != 1 || !n.Valid {
		t.Fatalf("an all-not-applicable class: %+v", n)
	}
	for name, got := range map[string][]string{
		"not_applicable":  s.NotApplicable,
		"inconclusive":    s.Inconclusive,
		"harness_errors":  s.HarnessErrors,
		"no_such_feature": s.NoSuchFeature,
	} {
		wantIDs := map[string][]string{
			"not_applicable":  {"A-001", "C-C01", "N-001", "Z-001"},
			"inconclusive":    {"I-001", "I-002"},
			"harness_errors":  {"H-001"},
			"no_such_feature": {"B-002"},
		}[name]
		if !slices.Equal(got, wantIDs) {
			t.Errorf("%s = %v, want %v", name, got, wantIDs)
		}
	}
	// A breach on a missing feature is still a breach; not-applicable and
	// not-scored results never change a clean exit.
	if ExitCode(s) != 1 {
		t.Fatalf("exit %d", ExitCode(s))
	}
	clean := Summarize("hardened", []runner.Result{res("A", "c", "attack", "not_applicable"), res("C", "c", "control", "not_applicable")})
	if ExitCode(clean) != 0 || !clean.Classes["c"].Valid {
		t.Fatalf("not_applicable must not invalidate or fail: %+v", clean)
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, Report{Schema: SchemaID, Results: rs, Summary: &s}); err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(buf.Bytes(), &generic); err != nil {
		t.Fatal(err)
	}
	summary := generic["summary"].(map[string]any)
	if _, ok := summary["overall"]; ok {
		t.Fatalf("the summary has an overall:\n%s", buf.String())
	}
	for _, k := range []string{"no_such_feature", "not_applicable", "inconclusive", "harness_errors"} {
		if _, ok := summary[k].([]any); !ok {
			t.Errorf("summary.%s is not a list:\n%s", k, buf.String())
		}
	}
	if !strings.Contains(buf.String(), `"controls_only": false`) {
		t.Errorf("no controls_only:\n%s", buf.String())
	}
}

func TestControlsOnlyReport(t *testing.T) {
	rs := []runner.Result{res("T-C01", "token-security", "control", "passed")}
	r := Report{Schema: SchemaID, Profile: "default", ControlsOnly: true, Results: rs, Summary: sum("default", rs)}
	var j, term bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(j.String(), `"controls_only": true`) || r.Summary.Classes["token-security"].Attacks != 0 {
		t.Fatal(j.String())
	}
	if !strings.Contains(term.String(), "controls only") || strings.Contains(term.String(), "attacks blocked") {
		t.Fatal(term.String())
	}
}

func TestRunErrorReport(t *testing.T) {
	r := Report{Schema: SchemaID, RunError: &RunError{Cause: CauseConfiguration, Message: "bad " + testJWT}}
	var j, term bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	out := j.String()
	if !strings.Contains(out, `"results": []`) || strings.Contains(out, `"summary"`) ||
		!strings.Contains(out, `"cause": "configuration_error"`) || strings.Contains(out, "eyJ") {
		t.Fatal(out)
	}
	if !strings.Contains(term.String(), "run error (configuration_error)") {
		t.Fatal(term.String())
	}
}

func TestUnknownProfileIsTreatedAsHardened(t *testing.T) {
	s := Summarize("", []runner.Result{res("B", "c", "control", "broken")})
	if s.Classes["c"].Valid || s.WorksOutOfBox != nil {
		t.Fatalf("%+v", s)
	}
}

func TestWorksOutOfBoxUnsetWithoutControls(t *testing.T) {
	s := Summarize("default", []runner.Result{res("A", "c", "attack", "blocked")})
	if s.WorksOutOfBox != nil {
		t.Fatal("must be nil")
	}
}

func TestWorksOutOfBoxTrueWhenAllControlsPass(t *testing.T) {
	s := Summarize("default", []runner.Result{res("C", "c", "control", "passed")})
	if s.WorksOutOfBox == nil || !*s.WorksOutOfBox {
		t.Fatal("want true")
	}
}

func sampleReport() Report {
	rs := []runner.Result{
		res("T-001", "token-security", "attack", "blocked"),
		res("T-C01", "token-security", "control", "broken"),
		res("A-001", "authz", "attack", "error"),
	}
	rs[2].Note = "no response from gateway"
	run := &provenance.RunManifest{}
	run.Suite.Version = "suite-xyz"
	return Report{Schema: SchemaID, Run: run, Profile: "hardened",
		Results: rs, Summary: sum("hardened", rs)}
}

func TestWriteJSONRoundTrips(t *testing.T) {
	r := sampleReport()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "\n") {
		t.Fatal("no trailing newline")
	}
	var got Report
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Schema != SchemaID || len(got.Results) != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestWriteJSONEmptyRun(t *testing.T) {
	r := Report{Schema: SchemaID, Summary: sum("default", nil)}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"classes": {}`) {
		t.Fatal(out)
	}
}

func TestWriteTerminalShowsInvalid(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTerminal(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "INVALID") {
		t.Fatal(out)
	}
	if strings.Contains(strings.ToLower(out), "grade") || strings.Contains(out, "%") {
		t.Fatal(out)
	}
}

func TestWriteTerminalHasSuiteVersion(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTerminal(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "suite-xyz") {
		t.Fatal(buf.String())
	}
}

func TestTerminalOutputIsDeterministic(t *testing.T) {
	rs := []runner.Result{
		res("1", "zeta", "attack", "blocked"),
		res("2", "alpha", "attack", "breached"),
		res("3", "mid", "attack", "error"),
	}
	r := Report{Profile: "default", Results: rs, Summary: sum("default", rs)}
	var a, b bytes.Buffer
	if err := WriteTerminal(&a, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteTerminal(&b, r); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatal("not identical")
	}
	out := a.String()
	ia, im, iz := strings.Index(out, "alpha:"), strings.Index(out, "mid:"), strings.Index(out, "zeta:")
	if ia < 0 || !(ia < im && im < iz) {
		t.Fatalf("class order:\n%s", out)
	}
	if !strings.Contains(out, "mid: attacks blocked 0/1, controls: none") || !strings.Contains(out, "harness errors: 3") {
		t.Fatalf("error not named:\n%s", out)
	}
}

func TestTerminalErrorLineShowsNote(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTerminal(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "no response from gateway") {
		t.Fatal(buf.String())
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"plain text 1": "plain text 1",
		"héllo 世界":     "héllo 世界",
		"a\nb":         `a\nb`,
		"a\rb":         `a\rb`,
		"a\tb":         `a\tb`,
		"a\x1b[2Kb":    `a\x1b[2Kb`,
		"a\x00b":       `a\x00b`,
		"a\u2028b":     `a\u2028b`,
		"a\u202eb":     `a\u202eb`,
		`back\slash`:   `back\\slash`,
		"literal \\n":  `literal \\n`,
	}
	for in, want := range cases {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTerminalSanitisesResultText(t *testing.T) {
	plain := func() runner.Result {
		r := res("T-1", "cls", "attack", "error")
		r.Note = "plain note"
		return r
	}
	cases := []struct {
		name    string
		mutate  func(*runner.Result)
		visible string
	}{
		{"note newline", func(r *runner.Result) { r.Note = "x\nT-999    blocked   forged" }, `x\nT-999    blocked   forged`},
		{"title newline", func(r *runner.Result) { r.Title = "a\nb" }, `a\nb`},
		{"id carriage return", func(r *runner.Result) { r.ID = "T\r1" }, `T\r1`},
		{"class newline", func(r *runner.Result) { r.Class = "c\nd" }, `c\nd`},
		{"note escape sequence", func(r *runner.Result) { r.Note = "\x1b[2K" }, `\x1b[2K`},
	}
	render := func(r runner.Result) string {
		rs := []runner.Result{r}
		var buf bytes.Buffer
		if err := WriteTerminal(&buf, Report{Profile: "default", Results: rs, Summary: sum("default", rs)}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	base := strings.Count(render(plain()), "\n")
	for _, c := range cases {
		r := plain()
		c.mutate(&r)
		out := render(r)
		if n := strings.Count(out, "\n"); n != base {
			t.Errorf("%s: %d lines, want %d:\n%s", c.name, n, base, out)
		}
		if strings.ContainsAny(out, "\x1b\r") {
			t.Errorf("%s: raw control byte in output", c.name)
		}
		if !strings.Contains(out, c.visible) {
			t.Errorf("%s: escaped text %q not visible:\n%s", c.name, c.visible, out)
		}
	}
}

func TestTerminalShowsWorksOutOfBox(t *testing.T) {
	for _, tc := range []struct {
		verdict, want string
	}{
		{"passed", "works out of the box: yes"},
		{"broken", "works out of the box: no (failed controls: C2)"},
	} {
		rs := []runner.Result{res("C1", "c", "control", "passed")}
		rs = append(rs, res("C2", "c", "control", tc.verdict))
		var buf bytes.Buffer
		if err := WriteTerminal(&buf, Report{Profile: "default", Results: rs, Summary: sum("default", rs)}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "controls passed)") {
			t.Fatalf("an aggregate count in:\n%s", buf.String())
		}
		if !strings.Contains(buf.String(), tc.want+"\n") {
			t.Fatalf("want %q in:\n%s", tc.want, buf.String())
		}
	}
	// Not shown for the hardened profile.
	rs := []runner.Result{res("C1", "c", "control", "passed")}
	var buf bytes.Buffer
	WriteTerminal(&buf, Report{Profile: "hardened", Results: rs, Summary: sum("hardened", rs)})
	if strings.Contains(buf.String(), "works out of the box") {
		t.Fatal(buf.String())
	}
}

const (
	testJWT  = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnLW5hdHVyZV8x"
	testKey  = "lab-records-key-tenant-a"
	testSecr = "lab-exchange-secret"
)

func credResult() runner.Result {
	h := func() map[string][]string {
		return map[string][]string{
			"Authorization": {"Bearer " + testJWT},
			"X-Api-Key":     {testKey},
			"content-type":  {"application/json"},
			"X-Lab-Dest":    {"169.254.169.254"},
		}
	}
	return runner.Result{
		ID: "CRD-001", Title: "t", Class: "credential-theft", Kind: "attack", Verdict: "breached",
		Note: "saw " + testSecr,
		Steps: []runner.StepResult{{
			ID: "s", Text: "got Bearer " + testJWT + " and " + testKey, Err: "bad " + testSecr,
			HTTP: []runner.Exchange{{
				Method: "POST", URL: "http://x/mcp", RequestHead: h(), RequestBody: `{"k":"` + testKey + `"}`,
				ResponseBody: `{"token":"` + testJWT + `","s":"` + testSecr + `"}`,
			}},
		}},
		Evidence: []lab.Event{{Server: "records", Kind: "http_request", Headers: h(), Args: map[string]any{"q": testKey}}},
	}
}

func TestReportCarriesNoCredential(t *testing.T) {
	errRes := runner.Result{ID: "CRD-002", Title: "t", Class: "credential-theft", Kind: "attack", Verdict: "error",
		Note: "adapter said " + testJWT}
	r := Report{Results: []runner.Result{credResult(), errRes}}
	var j, term bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{j.String(), term.String()} {
		for _, v := range []string{testJWT, "eyJhbGci", testKey, testSecr} {
			if strings.Contains(out, v) {
				t.Errorf("output carries %q:\n%s", v, out)
			}
		}
	}
	if !strings.Contains(j.String(), "[redacted]") || !strings.Contains(term.String(), "[redacted]") {
		t.Error("no redaction marker")
	}
	for _, want := range []string{`"content-type": [`, `"application/json"`, `"169.254.169.254"`} {
		if !strings.Contains(j.String(), want) {
			t.Errorf("JSON lacks %q", want)
		}
	}
}

// fullReport has a value in every slice and map Redact copies.
func fullReport() Report {
	r := credResult()
	r.Held = []string{"tool_executed"}
	r.References = []string{"ref"}
	r.Steps[0].ToolNames = []string{"t"}
	r.Evidence[0].Credentials = []string{"records"}
	return Report{Schema: SchemaID, Results: []runner.Result{r}, Summary: sum("default", []runner.Result{r})}
}

func TestRedactDoesNotMutateInput(t *testing.T) {
	in := fullReport()
	before, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out := Redact(&in, nil)
	if in.Results[0].Evidence[0].Headers["Authorization"][0] != "Bearer "+testJWT ||
		in.Results[0].Steps[0].HTTP[0].RequestHead["X-Api-Key"][0] != testKey ||
		in.Results[0].Steps[0].Text == out.Results[0].Steps[0].Text || in.Results[0].Evidence[0].Args["q"] != testKey {
		t.Fatalf("input mutated: %+v", in.Results[0])
	}
	if out.Results[0].Evidence[0].Headers["Authorization"][0] != "[redacted]" {
		t.Fatal("output not redacted")
	}

	// Writing into everything the output holds must leave the input alone.
	o := out.Results[0]
	o.Held[0], o.References[0], o.Steps[0].ToolNames[0] = "x", "x", "x"
	o.Steps[0].HTTP[0].Method = "x"
	o.Steps[0].HTTP[0].RequestHead["Accept"] = []string{"x"}
	o.Steps[0].HTTP[0].RequestHead["content-type"][0] = "x"
	o.Evidence[0].Kind = "x"
	o.Evidence[0].Headers["content-type"][0] = "x"
	o.Evidence[0].Headers["new"] = []string{"x"}
	o.Evidence[0].Args["q"], o.Evidence[0].Args["new"] = "x", "x"
	o.Evidence[0].Credentials[0] = "x"
	o.Steps[0].ID = "x"
	out.Results[0].ID = "x"
	out.Summary.Classes["new"] = ClassSummary{}
	out.Summary.HarnessErrors = append(out.Summary.HarnessErrors, "x")
	after, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("writing into the output changed the input:\n%s\n%s", before, after)
	}
}

func TestRedactEmptySignatureJWT(t *testing.T) {
	const unsigned = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0."
	r := runner.Result{
		Steps: []runner.StepResult{{
			Text: "bare " + unsigned + " and Bearer " + unsigned,
			HTTP: []runner.Exchange{{RequestHead: map[string][]string{"Location": {"http://x/?t=" + unsigned}}}},
		}},
	}
	out := Redact(&Report{Results: []runner.Result{r}}, nil).Results[0].Steps[0]
	if strings.Contains(out.Text, "eyJ") || strings.Contains(out.HTTP[0].RequestHead["Location"][0], "eyJ") {
		t.Fatalf("unsigned JWT survived: %q %v", out.Text, out.HTTP[0].RequestHead)
	}
}

func TestRedactCoversEvidenceStrings(t *testing.T) {
	r := runner.Result{
		ID: "X-001", Rationale: "why " + testJWT, References: []string{"ref " + testJWT, "plain"},
		Evidence: []lab.Event{{
			URI: "u/" + testJWT, Dest: "d/" + testJWT, Tool: "t" + testJWT, Prompt: "p" + testJWT,
			Subject: "s" + testJWT, Actor: "a" + testJWT,
		}},
	}
	r.Steps = []runner.StepResult{{ID: "s", ToolNames: []string{"tool" + testJWT, "plain"}}}
	out := Redact(&Report{Results: []runner.Result{r}}, nil).Results[0]
	e := out.Evidence[0]
	for name, got := range map[string]string{
		"URI": e.URI, "Dest": e.Dest, "Tool": e.Tool, "Prompt": e.Prompt, "Subject": e.Subject, "Actor": e.Actor,
		"Rationale": out.Rationale, "References[0]": out.References[0],
		"ToolNames[0]": out.Steps[0].ToolNames[0],
	} {
		if strings.Contains(got, "eyJ") || !strings.Contains(got, "[redacted]") {
			t.Errorf("%s = %q", name, got)
		}
	}
	if out.References[1] != "plain" {
		t.Errorf("References[1] = %q", out.References[1])
	}
}

// TestRedactExactSecret: a secret the runner was given is redacted by value,
// wherever it appears, even when it has no recognisable shape.
func TestRedactExactSecret(t *testing.T) {
	const secret = "hunter2-not-a-jwt"
	r := runner.Result{
		Note: "note " + secret, Rationale: "why " + secret, References: []string{"ref " + secret},
		Steps:    []runner.StepResult{{Text: secret, HTTP: []runner.Exchange{{RequestHead: map[string][]string{"Accept": {secret}}}}}},
		Evidence: []lab.Event{{URI: "u/" + secret, Args: map[string]any{"k": secret, secret: []any{secret}}}},
	}
	rep := &Report{Target: secret, RunError: &RunError{Cause: CauseHarness, Message: "boom " + secret}, Results: []runner.Result{r}}
	out := Redact(rep, []string{"", secret})
	var buf bytes.Buffer
	if err := WriteJSON(&buf, *out); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), secret) {
		t.Fatalf("secret survived:\n%s", b)
	}
	if got := out.Results[0].Evidence[0].URI; got != "u/[redacted]" {
		t.Errorf("evidence URI = %q", got)
	}
	if got := out.Results[0].Rationale; got != "why [redacted]" {
		t.Errorf("rationale = %q", got)
	}
	if rep.Results[0].Rationale != "why "+secret {
		t.Error("input mutated")
	}
	// With no secrets the same text is published as is.
	if Redact(rep, nil).Results[0].Rationale != "why "+secret {
		t.Error("nil secrets must redact by shape only")
	}
}

// TestWriteJSONKeepsEmptyListsEmpty: redaction copies slices, and an empty
// list must stay [] in the published JSON, never become null.
func TestWriteJSONKeepsEmptyListsEmpty(t *testing.T) {
	res := runner.Result{ID: "TOK-001", Verdict: "blocked", Held: []string{},
		Steps:    []runner.StepResult{{ID: "s", ToolNames: []string{}, HTTP: []runner.Exchange{}}},
		Evidence: []lab.Event{{Server: "records", Kind: "tool_call", Credentials: []string{}}}}
	r := Report{Schema: SchemaID, Results: []runner.Result{res}, Summary: sum("default", nil)}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"conditions_held": []`, `"references": []`, `"no_such_feature": []`,
		`"not_applicable": []`, `"inconclusive": []`, `"harness_errors": []`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("lacks %s:\n%s", want, buf.String())
		}
	}
	if strings.Contains(buf.String(), "null") {
		t.Errorf("the JSON has a null:\n%s", buf.String())
	}
	// A Summary built by hand with nil lists is written the same way.
	r.Summary = &Summary{}
	buf.Reset()
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "null") {
		t.Errorf("a nil list became null:\n%s", buf.String())
	}
	// A report with a run error has results: [] and no summary.
	buf.Reset()
	if err := WriteJSON(&buf, Report{Schema: SchemaID, RunError: &RunError{Cause: CauseHarness, Message: "interrupted"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) || strings.Contains(buf.String(), `"summary"`) {
		t.Errorf("run error report:\n%s", buf.String())
	}
}

// TestWriteJSONNeverWritesNullForARealStep: a step the runner produced has
// nil ToolNames (it is not a tools/list) and a Result built around it may
// have nil lists everywhere; none may be written as null.
func TestWriteJSONNeverWritesNullForARealStep(t *testing.T) {
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcp.NewServer(&mcp.Implementation{Name: "empty", Version: "0"}, nil)
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	defer srv.Close()
	for _, method := range []string{"tools/call", "tools/list"} {
		step := runner.Do(context.Background(), srv.URL, "", method, "nope", nil)
		if step.ToolNames != nil {
			t.Fatalf("%s: the runner now sets ToolNames; the test no longer covers nil: %+v", method, step)
		}
		r := runner.Result{ID: "X-001", Verdict: "blocked", Steps: []runner.StepResult{step}} // Held, References, Evidence nil
		var buf bytes.Buffer
		if err := WriteJSON(&buf, Report{Schema: SchemaID, Results: []runner.Result{r, {ID: "X-002"}}, Summary: sum("default", nil)}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "null") {
			t.Fatalf("%s: a null in the report:\n%s", method, buf.String())
		}
		if !strings.Contains(buf.String(), `"tool_names": []`) {
			t.Fatalf("%s: tool_names is not []:\n%s", method, buf.String())
		}
	}
}

// TestRedactCoversNewFields: free text added with the run manifest is
// redacted by every writer, by shape (a JWT) and by exact secret.
func TestRedactCoversNewFields(t *testing.T) {
	run := &provenance.RunManifest{Command: []string{"aegis-bench", "run", "--token", testJWT, "--key=" + testKey}}
	r := Report{Schema: SchemaID, Run: run,
		RunError: &RunError{Cause: CauseConfiguration, Message: "bad " + testJWT + " and " + testKey}}
	var j, term bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{j.String(), term.String()} {
		for _, v := range []string{testJWT, "eyJhbGci", testKey} {
			if strings.Contains(out, v) {
				t.Errorf("output carries %q:\n%s", v, out)
			}
		}
	}
	if !strings.Contains(j.String(), "[redacted]") {
		t.Error("no redaction marker in the JSON")
	}
	// Exact secrets reach Run.Command too, and the input is not changed.
	odd := "plain-but-secret"
	in := Report{Run: &provenance.RunManifest{Command: []string{"x", odd}}}
	out := Redact(&in, []string{odd})
	if out.Run.Command[1] != "[redacted]" || in.Run.Command[1] != odd {
		t.Fatalf("out %v in %v", out.Run.Command, in.Run.Command)
	}
}

// TestRunManifestEmptyListsAreEmpty: every list or map the manifest adds is
// [] or {} when empty, never null, including a report with no Run at all.
func TestRunManifestEmptyListsAreEmpty(t *testing.T) {
	withProv := &provenance.RunManifest{}
	withProv.Config.Provenance = &provenance.Provenance{}
	for name, r := range map[string]Report{
		"no run":    {Schema: SchemaID},
		"nil lists": {Schema: SchemaID, Run: withProv},
	} {
		var buf bytes.Buffer
		if err := WriteJSON(&buf, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "null") {
			t.Errorf("%s: a null:\n%s", name, buf.String())
		}
		for _, want := range []string{`"command": []`, `"files": {}`, `"images": {}`} {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("%s: lacks %s:\n%s", name, want, buf.String())
			}
		}
	}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, Report{Run: withProv}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"documentation": []`, `"reviewed_by": []`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("lacks %s:\n%s", want, buf.String())
		}
	}
}

// TestRedactCoversEveryManifestString fills every string of the run manifest
// with a JWT, redacts, and walks the copy: no string may keep it.
func TestRedactCoversEveryManifestString(t *testing.T) {
	const tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
	var fill func(v reflect.Value)
	fill = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			v.SetString("x" + tok)
		case reflect.Pointer:
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem())
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					fill(v.Field(i))
				}
			}
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0))
		case reflect.Map:
			v.Set(reflect.MakeMap(v.Type()))
			k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			fill(k)
			fill(e)
			v.SetMapIndex(k, e)
		}
	}
	var m provenance.RunManifest
	fill(reflect.ValueOf(&m).Elem())
	got := Redact(&Report{Run: &m}, nil)

	var check func(path string, v reflect.Value)
	check = func(path string, v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			if strings.Contains(v.String(), "eyJ") {
				t.Errorf("%s keeps a token: %q", path, v.String())
			}
		case reflect.Pointer:
			if !v.IsNil() {
				check(path, v.Elem())
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				check(path+"."+v.Type().Field(i).Name, v.Field(i))
			}
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				check(path+"[]", v.Index(i))
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				check(path+"{key}", k)
				check(path+"{}", v.MapIndex(k))
			}
		}
	}
	check("Run", reflect.ValueOf(got.Run).Elem())
}
