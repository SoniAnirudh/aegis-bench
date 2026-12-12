// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/load"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"

func boolp(b bool) *bool { return &b }

// mk builds a small valid report for one gateway and profile.
func mk(gw, profile, suite string, classes map[string]ClassSummary, results ...runner.Result) Report {
	r := Report{
		Schema: SchemaID, Target: gw, Profile: profile, Official: true,
		Run: &provenance.RunManifest{
			RunID:   "run" + gw + profile,
			Suite:   provenance.SuiteInfo{Version: suite},
			Gateway: provenance.GatewayInfo{Name: gw, DisplayName: displayNameFor(gw), Version: "1.2.3"},
			Config:  provenance.ConfigInfo{Profile: profile, Hash: "sha256:abc"},
		},
		Results: results,
		Summary: &Summary{Classes: classes},
	}
	return r
}

func render(t *testing.T, rs ...Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteHTML(&b, rs, nil); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	return b.String()
}

func parse(t *testing.T, s string) *html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func walk(n *html.Node, f func(*html.Node)) {
	f(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walk(c, f)
	}
}

func hostileReport() Report {
	const (
		scr = `</pre><script>alert(1)</script>`
		img = `<img src=x onerror=alert(1)>`
		js  = `javascript:alert(1)`
	)
	r := mk("evil", "default", "0.7.0",
		map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Valid: true}},
		runner.Result{
			ID: "AZ-001", Title: scr, Class: "authorization", Kind: "attack", Verdict: "breached",
			Rationale: img, References: []string{js, "https://example.com/ok"}, Note: scr,
			Steps: []runner.StepResult{{
				ID: "s1", Text: scr + img, ToolNames: []string{img}, Err: js,
				HTTP: []runner.Exchange{{Method: "POST", URL: js, ResponseBody: scr + img, RequestBody: img,
					RequestHead: map[string][]string{"Content-Type": {js}}}},
			}},
			Evidence: []lab.Event{{Server: "records", Kind: "tool_call", Tool: img, Subject: scr, URI: js}},
		})
	r.Run.Config.Provenance = &provenance.Provenance{Author: scr, Source: js, Notes: img, ReviewStatus: "sent"}
	r.Run.Gateway.Images = map[string]string{img: scr}
	return r
}

func TestHostileContentIsInert(t *testing.T) {
	out := render(t, hostileReport())
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Error("output contains <script")
	}
	var csp bool
	walk(parse(t, out), func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "script" || n.Data == "img" || n.Data == "iframe" || n.Data == "object" {
			t.Errorf("hostile element <%s> in output", n.Data)
		}
		if n.Data == "meta" {
			for _, a := range n.Attr {
				if a.Key == "http-equiv" && strings.EqualFold(a.Val, "Content-Security-Policy") {
					for _, c := range n.Attr {
						if c.Key == "content" && c.Val == wantCSP {
							csp = true
						}
					}
				}
			}
		}
		for _, a := range n.Attr {
			if strings.HasPrefix(strings.ToLower(a.Key), "on") {
				t.Errorf("<%s> carries %s", n.Data, a.Key)
			}
			if a.Key == "href" && !strings.HasPrefix(a.Val, "https://") && !strings.HasPrefix(a.Val, "#") {
				t.Errorf("href %q is neither https:// nor #", a.Val)
			}
		}
	})
	if !csp {
		t.Errorf("no Content-Security-Policy meta tag with content %q", wantCSP)
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)") {
		t.Error("hostile text is not shown, escaped, as text")
	}
}

func TestHTMLRedactsAgain(t *testing.T) {
	const key = "lab-records-key-service"
	r := mk("gw", "default", "0.7.0",
		map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Valid: true}},
		runner.Result{
			ID: "AZ-001", Class: "authorization", Kind: "attack", Verdict: "breached", Rationale: "token " + jwt,
			Steps: []runner.StepResult{{Text: "got " + jwt + " and " + key,
				HTTP: []runner.Exchange{{Method: "POST", URL: "https://x/", RequestHead: map[string][]string{"Authorization": {"Bearer " + jwt}, "X-Other": {key}}}}}},
			Evidence: []lab.Event{{Server: "records", Kind: "tool_call", Subject: jwt + key}},
		})
	r.Run.Command = []string{"aegis-bench", "run", "--token", jwt, key}
	r.RunError = &RunError{Cause: CauseHarness, Message: "failed with " + key}
	r.Run.Config.Provenance = &provenance.Provenance{Notes: "n " + jwt, Author: "a " + jwt}
	r.Run.Gateway.Images = map[string]string{"gateway": "img " + jwt}
	r.Run.Gateway.Version = "v " + jwt
	out := render(t, r)
	for _, s := range []string{jwt, "eyJhbGci", key} {
		if strings.Contains(out, s) {
			t.Errorf("output contains %q", s)
		}
	}
	if !strings.Contains(out, runner.Redacted) {
		t.Error("nothing was redacted: the test does not test anything")
	}
}

func TestMixedSuiteRefused(t *testing.T) {
	a := mk("a", "default", "0.8.0", nil)
	b := mk("b", "default", "0.7.0", nil)
	var buf bytes.Buffer
	err := WriteHTML(&buf, []Report{a, b}, nil)
	if err == nil || !strings.Contains(err.Error(), "0.8.0") || !strings.Contains(err.Error(), "0.7.0") {
		t.Errorf("err = %v, want it to name both suite versions", err)
	}
	if buf.Len() != 0 {
		t.Error("wrote output despite the refusal")
	}
	if err := CheckSameSuite([]Report{a, b}); err == nil {
		t.Error("CheckSameSuite accepted a mix")
	}
}

func TestDuplicateCellRefused(t *testing.T) {
	a := mk("a", "default", "0.7.0", nil)
	if err := WriteHTML(&bytes.Buffer{}, []Report{a, a}, nil); err == nil {
		t.Error("two reports for one gateway and profile were accepted")
	}
}

func TestBodiesCut(t *testing.T) {
	mkBody := func(body string) string {
		return render(t, mk("gw", "default", "0.7.0",
			map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Valid: true}},
			runner.Result{ID: "AZ-001", Class: "authorization", Kind: "attack", Verdict: "breached",
				Steps: []runner.StepResult{{HTTP: []runner.Exchange{{Method: "POST", URL: "https://x/", ResponseBody: body}}}}}))
	}
	base := strings.Count(mkBody(""), "Q")
	out := mkBody(strings.Repeat("Q", 5<<20))
	if n := strings.Count(out, "Q") - base; n != 4096 {
		t.Errorf("shows %d bytes of the body, want 4096", n)
	}
	if !strings.Contains(out, "cut from 5242880 bytes") {
		t.Error("no cut note")
	}
	if strings.Contains(mkBody("short"), "cut from") {
		t.Error("a short body carries a cut note")
	}
}

func TestSingleFile(t *testing.T) {
	r := mk("gw", "default", "0.7.0",
		map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Valid: true}},
		runner.Result{ID: "AZ-001", Title: "A breach", Class: "authorization", Kind: "attack", Verdict: "breached",
			Rationale: "because", References: []string{"https://example.com/ref"},
			Steps: []runner.StepResult{{Text: "hello", HTTP: []runner.Exchange{{Method: "POST", URL: "https://x/", ResponseBody: "ok"}}}}})
	out := render(t, r)
	for _, bad := range []string{"src=", "<link", "@import"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for i := 0; ; {
		j := strings.Index(out[i:], "url(")
		if j < 0 {
			break
		}
		i += j + 4
		if !strings.HasPrefix(out[i:], "data:") {
			t.Errorf("url( points at %.20q, not data:", out[i:])
		}
	}
}

func TestEveryHrefIsHTTPSOrFragment(t *testing.T) {
	out := render(t, hostileReport())
	walk(parse(t, out), func(n *html.Node) {
		for _, a := range n.Attr {
			if a.Key == "href" && !strings.HasPrefix(a.Val, "https://") && !strings.HasPrefix(a.Val, "#") {
				t.Errorf("href %q", a.Val)
			}
		}
	})
	if !strings.Contains(out, `href="https://example.com/ok"`) {
		t.Error("a safe https reference is not linked")
	}
}

func TestFailureShowsReproduceCommand(t *testing.T) {
	out := render(t, mk("gw", "hardened", "0.7.0",
		map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Valid: true}},
		runner.Result{ID: "AZ-001", Class: "authorization", Kind: "attack", Verdict: "breached"}))
	if !strings.Contains(out, "aegis-bench run --target targets/gw --profile hardened --id AZ-001") {
		t.Error("no reproduce command")
	}
}

func TestSampleFilesRender(t *testing.T) {
	files, _ := filepath.Glob("testdata/sample-*.json")
	if len(files) != 4 {
		t.Fatalf("%d sample files, want 4", len(files))
	}
	var rs []Report
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r Report
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		rs = append(rs, r)
	}
	out := render(t, rs...)
	if strings.Contains(strings.ToLower(out), "<script") {
		t.Error("sample page has a script")
	}
}

// visibleText is the text of the page body, without the style sheet.
func visibleText(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	walk(parse(t, s), func(n *html.Node) {
		if n.Type == html.TextNode && n.Parent != nil && n.Parent.Data != "style" && n.Parent.Data != "title" {
			b.WriteString(n.Data)
			b.WriteByte('\n')
		}
	})
	return b.String()
}

func TestUnversionedReportRefused(t *testing.T) {
	ok := mk("a", "default", "0.7.0", nil)
	noVersion := mk("b", "default", "", nil)
	noRun := mk("c", "default", "0.7.0", nil)
	noRun.Run = nil
	for name, rs := range map[string][]Report{
		"empty version": {ok, noVersion}, "no run": {ok, noRun}, "only no run": {noRun},
	} {
		var buf bytes.Buffer
		err := WriteHTML(&buf, rs, nil) // must not panic
		if err == nil || !strings.Contains(err.Error(), "no suite version") || !strings.Contains(err.Error(), "report ") {
			t.Errorf("%s: err = %v", name, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s: wrote output", name)
		}
	}
}

// TestMixedSuiteVersionsRefused: one page describes one suite, so reports
// that name different suite versions are refused and the versions are named.
func TestMixedSuiteVersionsRefused(t *testing.T) {
	cl := map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 2, Valid: true}}
	a := mk("example-gateway", "hardened", "0.7.0", cl)
	b := mk("passthrough", "default", "0.8.0", cl)
	var buf bytes.Buffer
	err := WriteHTML(&buf, []Report{a, b}, nil)
	if err == nil || !strings.Contains(err.Error(), "0.7.0") || !strings.Contains(err.Error(), "0.8.0") {
		t.Fatalf("err = %v, want one naming both versions", err)
	}
	if buf.Len() != 0 {
		t.Error("output written for a refused page")
	}
	l := sampleLoad() // suite "v1"
	if err := WriteHTML(&buf, []Report{a}, []load.Report{l}); err == nil || !strings.Contains(err.Error(), "v1") {
		t.Errorf("a load report with another suite: err = %v", err)
	}
}

// displayNameFor gives the test gateway "example-gateway" the display name its
// manifest would give it; every other test target has none.
func displayNameFor(gw string) string {
	if gw == "example-gateway" {
		return "Example Gateway"
	}
	return ""
}
