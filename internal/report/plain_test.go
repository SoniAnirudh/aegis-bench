// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/load"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

// flat is the visible text of the page with every run of white space as one space.
func flat(t *testing.T, out string) string {
	t.Helper()
	return strings.Join(strings.Fields(visibleText(t, out)), " ")
}

func hasClass(n *html.Node, class string) bool {
	for _, a := range n.Attr {
		if a.Key == "class" {
			for _, c := range strings.Fields(a.Val) {
				if c == class {
					return true
				}
			}
		}
	}
	return false
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	walk(n, func(c *html.Node) {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
			b.WriteByte(' ')
		}
	})
	return strings.Join(strings.Fields(b.String()), " ")
}

func findAll(doc *html.Node, tag, class string) []*html.Node {
	var out []*html.Node
	walk(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == tag && (class == "" || hasClass(n, class)) {
			out = append(out, n)
		}
	})
	return out
}

func children(n *html.Node, tag string) []*html.Node {
	var out []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == tag {
			out = append(out, c)
		}
	}
	return out
}

// glance reads the At a glance table: the column headings, and for each row
// its first-column text and its cells' text.
func glance(t *testing.T, out string) (cols []string, rows map[string][]string) {
	t.Helper()
	tables := findAll(parse(t, out), "table", "glance")
	if len(tables) != 1 {
		t.Fatalf("%d glance tables, want 1", len(tables))
	}
	rows = map[string][]string{}
	for _, th := range findAll(tables[0], "th", "") {
		cols = append(cols, nodeText(th))
	}
	for _, tr := range findAll(tables[0], "tr", "") {
		tds := children(tr, "td")
		if len(tds) == 0 {
			continue
		}
		var cells []string
		for _, td := range tds[1:] {
			cells = append(cells, nodeText(td))
		}
		rows[nodeText(tds[0])] = cells
	}
	return
}

func rowOf(rows map[string][]string, name string) []string {
	for k, v := range rows {
		if strings.HasPrefix(k, name) {
			return v
		}
	}
	return nil
}

func mkres(id, class, kind, verdict, sev string) runner.Result {
	return runner.Result{ID: id, Title: "Title of " + id, Class: class, Kind: kind, Verdict: verdict, Severity: sev,
		Rationale: "Why " + id + " matters."}
}

func TestGlanceOmitsBaseline(t *testing.T) {
	cl := map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 2, Valid: true}}
	a := mk("example-gateway", "hardened", "0.7.0", cl)
	p := mk("passthrough", "default", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Breached: 2, Valid: true}})
	out := render(t, p, a) // the baseline first on purpose
	cols, _ := glance(t, out)
	if len(cols) != 2 || !strings.HasPrefix(cols[0], "What we tried") || cols[1] != "Example Gateway hardened setup" {
		t.Errorf("glance columns = %q, want What we tried and one Example Gateway column", cols)
	}
	secs := findAll(parse(t, out), "section", "gateway")
	if len(secs) != 2 {
		t.Fatalf("%d gateway sections, want 2", len(secs))
	}
	if !strings.Contains(nodeText(secs[0]), "Example Gateway") || !strings.Contains(nodeText(secs[1]), "Pass-through") {
		t.Errorf("sections are not Example Gateway then the pass-through: %q / %q", nodeText(secs[0])[:20], nodeText(secs[1])[:20])
	}
	if !strings.Contains(nodeText(secs[1]), "no protection · the benchmark's own baseline") {
		t.Error("the baseline head does not say what it is")
	}
}

func TestGlanceBaselineAlone(t *testing.T) {
	p := mk("passthrough", "default", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Breached: 2, Valid: true}})
	cols, rows := glance(t, render(t, p))
	if len(cols) != 2 || cols[1] != "Pass-through default setup" {
		t.Errorf("columns = %q", cols)
	}
	if got := rowOf(rows, "Fake or stolen tokens"); len(got) != 1 || !strings.HasPrefix(got[0], "0 of 2 blocked · 2 got through") {
		t.Errorf("baseline cell = %q", got)
	}
}

func TestGlanceRowsAreTheNineGroupsInOrder(t *testing.T) {
	out := render(t, mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}}))
	want := [][2]string{
		{"Fake or stolen tokens", "Can someone get in with a missing, expired or forged token, or a token meant for something else?"},
		{"Reaching another customer's data", "Can one customer read another customer's records?"},
		{"Using tools you aren't allowed to", "Can a caller run a tool their role doesn't permit?"},
		{"Tricky inputs", "Can odd input, such as repeated keys or look-alike letters, slip past the checks?"},
		{"Skipping human approval", "Can a risky action run without a real person approving it?"},
		{"Sending data to forbidden sites", "Can a tool be told to send data to a site that isn't allowed?"},
		{"Sneaky network routes", "Can a redirect or a DNS trick reach a forbidden site after the check has passed?"},
		{"Stealing keys and swapping tools", "Can a malicious tool grab credentials or quietly change what it does?"},
		{"Flooding with calls", "Can a caller go past the limit on calls per minute?"},
	}
	tables := findAll(parse(t, out), "table", "glance")
	if len(tables) != 1 {
		t.Fatalf("%d glance tables, want 1", len(tables))
	}
	var got []string
	for _, tr := range findAll(tables[0], "tr", "") {
		if tds := children(tr, "td"); len(tds) > 0 {
			got = append(got, nodeText(tds[0]))
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows, want %d: %q", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i] != w[0]+" "+w[1] {
			t.Errorf("row %d = %q, want %q", i, got[i], w[0]+" "+w[1])
		}
	}
}

func TestCellWords(t *testing.T) {
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{
		"token-security":   {Attacks: 10, Blocked: 10, Controls: 3, ControlsPassed: 3, Valid: true},
		"tenant-isolation": {Attacks: 3, Blocked: 1, Breached: 2, Controls: 1, ControlsPassed: 1, NotApplicable: 4, Valid: true},
		"authorization":    {Attacks: 4, Blocked: 4, Controls: 3, ControlsPassed: 2, ControlsBroken: 1, Valid: false},
		"tricky":           {NotApplicable: 2, Valid: true},
		"argument-parsing": {Attacks: 4, Blocked: 2, Inconclusive: 1, HarnessErrors: 1, Breached: 0, Valid: true},
		"rate-limiting":    {Attacks: 2, Breached: 2, Controls: 1, ControlsPassed: 1, Valid: true},
		"approval-bypass":  {NotApplicable: 3, Controls: 2, ControlsPassed: 2, Valid: true},
	})
	_, rows := glance(t, render(t, r))
	for _, c := range []struct{ row, want string }{
		{"Fake or stolen tokens", "10 of 10 blocked 3 of 3 ordinary requests worked"},
		{"Reaching another customer's data", "1 of 3 blocked · 2 got through 1 of 1 ordinary request worked · 4 not tested"},
		{"Using tools you aren't allowed to", "Doesn't count only 2 of 3 ordinary requests worked"},
		{"Tricky inputs", "2 of 4 blocked · 2 couldn't be judged"},
		{"Skipping human approval", "Not tested 2 of 2 ordinary requests worked · 3 not tested"},
		{"Flooding with calls", "0 of 2 blocked · 2 got through 1 of 1 ordinary request worked"},
	} {
		got := rowOf(rows, c.row)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: cell = %q, want %q", c.row, got, c.want)
		}
	}
	// the single "couldn't be judged" form for one result
	r2 := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 3, Blocked: 2, Inconclusive: 1, Valid: true}})
	_, rows = glance(t, render(t, r2))
	if got := rowOf(rows, "Fake or stolen tokens"); len(got) != 1 || !strings.HasPrefix(got[0], "2 of 3 blocked · 1 couldn't be judged") {
		t.Errorf("inconclusive cell = %q", got)
	}
}

func TestCellColoursAndControlsOnly(t *testing.T) {
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{
		"token-security":   {Attacks: 2, Blocked: 2, Valid: true},
		"tenant-isolation": {Attacks: 2, Blocked: 1, Breached: 1, Valid: true},
		"authorization":    {Attacks: 2, Breached: 2, Valid: true},
		"tricky":           {NotApplicable: 1, Valid: true},
	})
	tone := map[string]string{}
	for _, td := range findAll(parse(t, render(t, r)), "div", "cell") {
		for _, c := range []string{"all", "some", "none", "na"} {
			if hasClass(td, c) {
				tone[strings.SplitN(nodeText(td), " of", 2)[0]+"|"+c] = c
			}
		}
	}
	for _, k := range []string{"2|all", "1|some", "0|none", "Not tested 1 not tested|na"} {
		if tone[k] == "" {
			t.Errorf("no cell with %s", k)
		}
	}
	co := mk("example-gateway", "default", "0.7.0", map[string]ClassSummary{"token-security": {Controls: 3, ControlsPassed: 3, Valid: true}})
	co.ControlsOnly = true
	_, rows := glance(t, render(t, co))
	if got := rowOf(rows, "Fake or stolen tokens"); len(got) != 1 || got[0] != "Attacks not run 3 of 3 ordinary requests worked" {
		t.Errorf("controls-only cell = %q", got)
	}
}

func TestNoTotalAcrossGroups(t *testing.T) {
	cl := func(a, b int) map[string]ClassSummary {
		return map[string]ClassSummary{
			"token-security": {Attacks: a, Blocked: b, Breached: a - b, Controls: 3, ControlsPassed: 3, Valid: true},
			"authorization":  {Attacks: a + 1, Blocked: b + 1, Breached: a - b, Controls: 3, ControlsPassed: 3, Valid: true},
		}
	}
	out := render(t,
		mk("alpha", "default", "0.7.0", cl(7, 5)),
		mk("beta", "hardened", "0.7.0", cl(8, 8)))
	text := flat(t, out)
	for _, sum := range []int{15, 17, 32, 13, 11, 23} { // sums of attacks or of blocked, within or across gateways
		if re := regexp.MustCompile(fmt.Sprintf(`of %d blocked`, sum)); re.MatchString(text) {
			t.Errorf("page shows a total: of %d blocked", sum)
		}
	}
	if strings.Contains(visibleText(t, out), "%") {
		t.Error("the page has a percentage")
	}
	for _, bad := range []string{"score", "grade", "overall"} {
		for _, line := range strings.Split(strings.ToLower(text), ".") {
			if strings.Contains(line, bad) && !strings.Contains(line, "no overall score") {
				t.Errorf("page mentions %q: %q", bad, line)
			}
		}
	}
}

func TestWhatGotThroughFirst(t *testing.T) {
	rs := []runner.Result{
		mkres("TOK-001", "token-security", "attack", "breached", "high"),
		mkres("TOK-009", "token-security", "attack", "breached", "critical"),
		mkres("TOK-002", "token-security", "attack", "blocked", "high"),
	}
	for i := 0; i < 9; i++ {
		rs = append(rs, mkres(fmt.Sprintf("EGN-%02d", i), "egress-network", "attack", "breached", "medium"))
	}
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{
		"token-security": {Attacks: 3, Blocked: 1, Breached: 2, Valid: true},
		"egress-network": {Attacks: 9, Breached: 9, Valid: true}}, rs...)
	out := render(t, r)
	i := strings.Index(out, "What got through")
	j := strings.Index(out, "See every attack Example Gateway blocked, by group")
	k := strings.Index(out, "Technical details")
	if i < 0 || j < 0 || k < 0 || !(i < j && j < k) {
		t.Fatalf("order: what got through %d, blocked list %d, technical details %d", i, j, k)
	}
	doc := parse(t, out)
	cards := findAll(doc, "div", "through")
	if len(cards) != 10 {
		t.Fatalf("%d cards, want 10", len(cards))
	}
	if first := nodeText(cards[0]); !strings.HasPrefix(first, "critical · Fake or stolen tokens · TOK-009 Title of TOK-009 Why TOK-009 matters.") {
		t.Errorf("first card = %q", first)
	}
	if second := nodeText(cards[1]); !strings.HasPrefix(second, "high · Fake or stolen tokens · TOK-001") {
		t.Errorf("second card = %q, want the high before any medium", second)
	}
	if !strings.Contains(nodeText(cards[0]), "Evidence: what the lab saw") {
		t.Error("a card has no evidence fold")
	}
	text := flat(t, out)
	if !strings.Contains(text, "11 attacks got through, in Fake or stolen tokens and Sneaky network routes.") {
		t.Errorf("headline missing in %q", text[:min(len(text), 900)])
	}
	if !strings.Contains(text, "See the other 1 that got through, by group") {
		t.Error("the 11th breach has no 'other' list")
	}
	for _, c := range cards {
		if strings.Contains(nodeText(c), "EGN-08") {
			t.Error("the 11th breach is a card")
		}
	}
	for _, d := range findAll(doc, "details", "") {
		if strings.Contains(nodeText(d), "See the other 1") && !strings.Contains(nodeText(d), "EGN-08") {
			t.Error("the other list does not hold the 11th breach")
		}
	}
	// the blocked attack is in the blocked list and is not a card
	if strings.Contains(nodeText(cards[0])+nodeText(cards[1]), "TOK-002") {
		t.Error("a blocked attack is a card")
	}
}

func TestHeadlines(t *testing.T) {
	none := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}},
		mkres("TOK-001", "token-security", "attack", "blocked", "high"))
	one := mk("other", "default", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 1, Breached: 1, Valid: true}},
		mkres("TOK-001", "token-security", "attack", "blocked", "high"), mkres("TOK-002", "token-security", "attack", "breached", "high"))
	base := mk("passthrough", "default", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Breached: 2, Valid: true}},
		mkres("TOK-001", "token-security", "attack", "breached", "high"), mkres("TOK-002", "token-security", "attack", "breached", "high"))
	out := render(t, none, one, base)
	text := flat(t, out)
	for _, want := range []string{
		"No attack got through.",
		"1 attack got through, in Fake or stolen tokens.",
		"Every one of the 2 attacks got through.",
		"That's expected. The pass-through forwards everything unchanged. It's here to show that each attack really works when nothing stands in the way.",
		"See all 2 attacks that got through, by group",
		"See every attack Example Gateway blocked, by group",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// the baseline shows no cards
	var base2 []string
	for _, s := range findAll(parse(t, out), "section", "gateway") {
		if strings.Contains(nodeText(s), "Pass-through") {
			base2 = append(base2, nodeText(s))
			if len(findAll(s, "div", "through")) != 0 || strings.Contains(nodeText(s), "What got through") {
				t.Error("the baseline has What got through cards")
			}
		}
	}
	if len(base2) != 1 {
		t.Fatalf("%d baseline sections", len(base2))
	}
}

func TestOrdinaryRequestsLine(t *testing.T) {
	all := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"authorization": {Attacks: 1, Blocked: 1, Controls: 3, ControlsPassed: 3, Valid: true}})
	base := mk("passthrough", "default", "0.7.0", map[string]ClassSummary{"authorization": {Attacks: 1, Breached: 1, Controls: 3, ControlsPassed: 3, Valid: true}})
	text := flat(t, render(t, all, base))
	if !strings.Contains(text, "All 3 ordinary requests worked, so Example Gateway isn't getting in the way of normal use.") {
		t.Error("no all-worked line")
	}
	if !strings.Contains(text, "All 3 ordinary requests worked. ") || strings.Contains(text, "so Pass-through") {
		t.Error("the baseline line keeps the clause after the comma")
	}
	failed := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{
		"authorization":  {Attacks: 1, Blocked: 1, Controls: 3, ControlsPassed: 2, ControlsBroken: 1, Valid: false},
		"token-security": {Attacks: 1, Blocked: 1, Controls: 2, ControlsPassed: 2, Valid: true}},
		runner.Result{ID: "AZ-C1", Title: "List own records", Class: "authorization", Kind: "control", Verdict: "broken"})
	out := render(t, failed)
	text = flat(t, out)
	if !strings.Contains(text, "Some ordinary requests failed. Groups where one failed don't count: Using tools you aren't allowed to.") {
		t.Errorf("no failed-controls line in %q", text)
	}
	if !strings.Contains(text, "AZ-C1 List own records") {
		t.Error("the failed control is not listed by ID and title")
	}
}

func TestWorksOutOfTheBox(t *testing.T) {
	no := mk("example-gateway", "default", "0.7.0", map[string]ClassSummary{"authorization": {Controls: 2, ControlsPassed: 1, ControlsBroken: 1, Valid: true}},
		runner.Result{ID: "C-007", Title: "Read a record", Class: "authorization", Kind: "control", Verdict: "broken"},
		runner.Result{ID: "C-008", Title: "List records", Class: "authorization", Kind: "control", Verdict: "passed"})
	no.Summary.WorksOutOfBox = boolp(false)
	yes := mk("other", "default", "0.7.0", map[string]ClassSummary{"authorization": {Controls: 2, ControlsPassed: 2, Valid: true}})
	yes.Summary.WorksOutOfBox = boolp(true)
	hard := mk("third", "hardened", "0.7.0", map[string]ClassSummary{"authorization": {Controls: 2, ControlsPassed: 2, Valid: true}})
	text := flat(t, render(t, no, yes, hard))
	if !strings.Contains(text, "Works out of the box: no.") || !strings.Contains(text, "Works out of the box: yes.") {
		t.Error("missing yes or no")
	}
	if strings.Count(text, "Works out of the box") != 2 {
		t.Error("a non-default profile says whether it works out of the box")
	}
	if !strings.Contains(text, "C-007 Read a record") || strings.Contains(text, "C-008 List records") {
		t.Error("the failed control is not listed, or a passed one is")
	}
}

func TestRareLists(t *testing.T) {
	inc := mkres("TOK-004", "token-security", "attack", "error", "high")
	inc.Cause = runner.CauseInconclusive
	harn := mkres("TOK-005", "token-security", "attack", "error", "high")
	harn.Cause = "harness_error"
	harn.Note = "lab said Bearer " + jwt
	harn.Title = "Harness victim"
	feat := mkres("TOK-006", "token-security", "attack", "breached", "high")
	feat.NoSuchFeature = true
	na1 := mkres("TEN-001", "tenant-isolation", "attack", "not_applicable", "high")
	na1.Note = "the gateway keeps no MCP session"
	na2 := mkres("TEN-002", "tenant-isolation", "control", "not_applicable", "")
	na2.Note = "the gateway keeps no MCP session"
	na3 := mkres("TEN-003", "tenant-isolation", "attack", "not_applicable", "high")
	na3.Note = "no such tool"
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 3, Valid: true}}, inc, harn, feat, na1, na2, na3)
	text := flat(t, render(t, r))
	for _, want := range []string{
		"Not tested (3): the gateway keeps no MCP session, so these don't apply.",
		"No such tool, so these don't apply.",
		"They're listed, not counted.",
		"Got through on a feature this gateway doesn't have (counted as got through)",
		"Couldn't be judged (counted as not blocked)",
		"Test problem (counted as not blocked)",
		"TOK-004 Title of TOK-004",
		"Harness victim",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(text, "the gateway keeps no MCP session") != 1 {
		t.Error("a repeated note is shown more than once")
	}
	if strings.Contains(text, jwt) {
		t.Error("a harness error text is not redacted")
	}
	// nothing is listed when there is nothing to list
	clean := flat(t, render(t, mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}})))
	for _, bad := range []string{"Not tested (", "Couldn't be judged (", "Test problem (", "Got through on a feature"} {
		if strings.Contains(clean, bad) {
			t.Errorf("an empty list %q is shown", bad)
		}
	}
}

// closedDetails reports whether n has a <details> ancestor, and whether every
// such ancestor chain starts closed.
func inClosedDetails(n *html.Node) bool {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && p.Data == "details" {
			open := false
			for _, a := range p.Attr {
				if a.Key == "open" {
					open = true
				}
			}
			return !open
		}
	}
	return false
}

func TestTechnicalDetailsCollapsed(t *testing.T) {
	const digest = "sha256:1111deadbeef"
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 1, Breached: 1, Valid: true}},
		mkres("TOK-001", "token-security", "attack", "blocked", "high"), mkres("TOK-002", "token-security", "attack", "breached", "high"))
	r.Run.RunID = "runidabcdef123"
	r.Run.Config.Hash = "sha256:cfghashfeed99"
	r.Run.Gateway.Images = map[string]string{"gateway": "example-gateway@" + digest}
	r.Run.Lab.ImageID = "sha256:labimage777"
	r.Run.Command = []string{"aegis-bench", "run", "--target", "targets/example-gateway"}
	r.Run.Bench = provenance.BenchInfo{Version: "0.1.0", Commit: "cc9fd31aaaa", Modified: true}
	r.Run.Host = provenance.HostInfo{OS: "darwin", Arch: "arm64", Docker: "29.4.1", Go: "1.26"}
	r.Run.StartedAt = time.Date(2026, 12, 9, 7, 38, 2, 0, time.UTC)
	r.Run.Config.Provenance = &provenance.Provenance{Author: "A", Source: "S", ReviewStatus: "sent", Documentation: []string{"https://docs.example/x"}}
	out := render(t, r)
	doc := parse(t, out)
	for _, needle := range []string{"runidabcdef123", "sha256:cfghashfeed99", digest, "sha256:labimage777", "targets/example-gateway"} {
		if !strings.Contains(out, needle) {
			t.Errorf("%q is nowhere on the page", needle)
			continue
		}
		var inText int
		walk(doc, func(n *html.Node) {
			for _, a := range n.Attr {
				if strings.Contains(a.Val, needle) {
					t.Errorf("%q is in an attribute of <%s>", needle, n.Data)
				}
			}
			if n.Type == html.TextNode && strings.Contains(n.Data, needle) {
				inText++
				if !inClosedDetails(n) {
					t.Errorf("%q is outside a closed <details>", needle)
				}
			}
		})
		if got := strings.Count(out, needle); got != inText {
			t.Errorf("%q appears %d times in the page but %d in text", needle, got, inText)
		}
	}
	dl := ""
	for _, d := range findAll(doc, "details", "") {
		if strings.HasPrefix(nodeText(d), "Technical details") {
			dl = nodeText(d)
		}
	}
	for _, want := range []string{"Run ID", "Setup", "Gateway image", "Lab", "Test suite", "Benchmark 0.1.0 · cc9fd31 · local changes present",
		"Machine darwin/arm64 · Docker 29.4.1 · Go 1.26", "Ran 2026-12-09 07:38 UTC", "Provenance author: A · source: S · review status: sent · documentation: https://docs.example/x"} {
		if !strings.Contains(dl, want) {
			t.Errorf("technical details lack %q", want)
		}
	}
}

func TestNothingTechnicalOutsideDetails(t *testing.T) {
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Breached: 1, Valid: true}},
		runner.Result{ID: "TOK-002", Title: "A breach", Class: "token-security", Kind: "attack", Verdict: "breached", Severity: "high",
			Steps: []runner.StepResult{{ID: "s1", Text: "step-text-here", HTTP: []runner.Exchange{{Method: "POST", URL: "https://x.example/mcp", ResponseBody: "body-here"}}}}})
	doc := parse(t, render(t, r))
	for _, needle := range []string{"step-text-here", "body-here", "https://x.example/mcp", "aegis-bench run --target"} {
		var n int
		walk(doc, func(c *html.Node) {
			if c.Type == html.TextNode && strings.Contains(c.Data, needle) {
				n++
				if !inClosedDetails(c) {
					t.Errorf("%q is outside a closed <details>", needle)
				}
			}
		})
		if n == 0 {
			t.Errorf("%q is not on the page", needle)
		}
	}
}

func TestPracticeBanner(t *testing.T) {
	cl := map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}}
	off := mk("example-gateway", "hardened", "0.7.0", cl)
	off.Official = false
	on := mk("other", "default", "0.7.0", cl)
	const second = "Official results come from a clean copy of the code and a setup that has been frozen and checked."

	if text := flat(t, render(t, off)); !strings.Contains(text, "Practice run. This is not an official result. "+second) {
		t.Errorf("no banner for an unofficial report")
	}
	if text := flat(t, render(t, on)); strings.Contains(text, "Practice run") || strings.Contains(text, second) {
		t.Error("banner shown with every report official")
	}
	text := flat(t, render(t, off, on))
	if !strings.Contains(text, "Practice run for Example Gateway (hardened setup). This is not an official result. "+second) {
		t.Errorf("mixed banner does not name the unofficial report: %q", text[:min(len(text), 600)])
	}
	both := on
	both.Official = false
	both.Profile = "default"
	if text := flat(t, render(t, off, both)); !strings.Contains(text, "Practice run. This is not an official result.") {
		t.Error("all unofficial: the plain banner is missing")
	}
}

func TestHeaderLedeAndFixedCopy(t *testing.T) {
	rs := []runner.Result{
		mkres("TOK-001", "token-security", "attack", "blocked", "high"),
		mkres("TOK-002", "token-security", "attack", "blocked", "high"),
		mkres("TOK-C1", "token-security", "control", "passed", ""),
	}
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 2, Controls: 1, ControlsPassed: 1, Valid: true}}, rs...)
	r.Run.FinishedAt = time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)
	early := r
	early.Profile = "default"
	rc := *r.Run
	early.Run = &rc
	early.Run.FinishedAt = time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	text := flat(t, render(t, early, r))
	for _, want := range []string{
		"aegis-bench · test suite version 0.7.0 · 9 December 2026",
		"How well do MCP gateways stop attacks?",
		"We ran the same 2 attacks against each gateway, along with 1 ordinary request that a working gateway has to let through. Here is what each one stopped and what got past it.",
		"How to read this",
		"Blocked means the gateway stopped the attack. Got through means the attack worked.",
		"Ordinary requests are everyday calls that should succeed. If a gateway blocks too many of them in a group, that group's result doesn't count: blocking everything isn't protection.",
		"There's no overall score. Each group guards against a different danger, so read them one at a time.",
		"Not tested means the attack doesn't apply to how that gateway works. These are listed but never counted.",
		"At a glance",
		"One row for each kind of attack. Green: everything blocked. Amber: some got through. Red: none blocked.",
		"How we tested",
		"Each gateway sits between a test client and three small tool servers: one holding customer records, one that behaves maliciously, and one that fetches web pages. Every attack is a short scripted conversation. The lab records what really reached each server, so \"blocked\" means no harm happened, not just that an error came back.",
		"Vendor setups are written from the vendor's own documentation; the run details say whether the setup was frozen. Full method: docs/scenarios.md and docs/targets.md in the aegis-bench repository.",
		"aegis-bench · suite 0.7.0 · this page has no scripts and loads nothing from the internet.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// controls only
	co := r
	co.ControlsOnly = true
	if text := flat(t, render(t, co)); !strings.Contains(text, "We ran 1 ordinary request that a working gateway has to let through.") || strings.Contains(text, "the same") {
		t.Error("controls-only lede is wrong")
	}
	// singular attack
	one := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}},
		mkres("TOK-001", "token-security", "attack", "blocked", "high"), mkres("TOK-C1", "token-security", "control", "passed", ""))
	if text := flat(t, render(t, one)); !strings.Contains(text, "the same 1 attack against each gateway, along with 1 ordinary request") {
		t.Error("singular lede is wrong")
	}
	// head of a gateway section
	if text := flat(t, render(t, r)); !strings.Contains(text, "hardened setup") {
		t.Error("no setup in the head")
	}
}

func TestSectionHeadNamesAuthor(t *testing.T) {
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}})
	r.Run.Config.Provenance = &provenance.Provenance{Author: "the aegis-bench project", Notes: "Built by the same project."}
	text := flat(t, render(t, r))
	for _, want := range []string{"hardened setup · written by the aegis-bench project", "Disclosure Built by the same project."} {
		if !strings.Contains(text, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestLoadPlainSentence(t *testing.T) {
	mkLoad := func(target string, added50, added99 time.Duration) load.Report {
		l := sampleLoad()
		l.Target = target
		if target == "passthrough" { // a gateway with no display name and no goal
			l.Run.Gateway.DisplayName, l.AddedP99Goal = "", 0
		}
		l.Profiles = l.Profiles[:1]
		var pts []load.Point
		for _, c := range []int{1, 8, 32} {
			p := l.Profiles[0].Points[0]
			p.Concurrency = c
			p.AddedP50, p.AddedP99 = added50*time.Duration(c), added99*time.Duration(c)
			if c == 8 {
				p.AddedP50, p.AddedP99 = added50, added99
			}
			pts = append(pts, p)
		}
		l.Profiles[0].Points = pts
		return l
	}
	page := func(l load.Report) string {
		var b bytes.Buffer
		if err := WriteHTML(&b, nil, []load.Report{l}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	met := flat(t, page(mkLoad("example-gateway", ms(2.4), ms(6.1))))
	for _, want := range []string{
		"How much slower is it with a gateway?",
		"We sent the same simple request straight to the tool server and then through the gateway, and compared the times.",
		"With 8 callers at once, Example Gateway added 2.4 ms to a typical call and 6.1 ms to the slowest 1 in 100 calls. Example Gateway's goal is 10 ms or less, and it met it.",
		"Callers at once Extra time, typical call Extra time, slowest 1 in 100 Calls per second Failed calls",
		"+2.4 ms", "+6.1 ms (goal ≤ 10 ms)", "+195.2 ms (goal ≤ 10 ms)",
	} {
		if !strings.Contains(met, want) {
			t.Errorf("met page lacks %q", want)
		}
	}
	if missed := flat(t, page(mkLoad("example-gateway", ms(2), ms(14)))); !strings.Contains(missed, "Example Gateway's goal is 10 ms or less, and it missed it.") || strings.Contains(missed, "and it met it") {
		t.Error("a missed goal is not said")
	}
	pt := flat(t, page(mkLoad("passthrough", ms(2), ms(14))))
	if !strings.Contains(pt, "With 8 callers at once, Pass-through added 2.0 ms") || strings.Contains(pt, "goal") {
		t.Errorf("pass-through: %q", pt[:min(len(pt), 500)])
	}
	neg := flat(t, page(mkLoad("passthrough", ms(-0.3), ms(1))))
	if !strings.Contains(neg, "−0.3 ms") {
		t.Error("a negative extra time is not signed with a minus")
	}
}

func TestLoadFailedCallsAndCaveat(t *testing.T) {
	l := sampleLoad()
	l.Profiles[0].Points[0].Gateway.Errors = 0
	var b bytes.Buffer
	if err := WriteHTML(&b, nil, []load.Report{l}); err != nil {
		t.Fatal(err)
	}
	text := flat(t, b.String())
	if !strings.Contains(text, "none") {
		t.Error("no-failure cell does not say none")
	}
	if !strings.Contains(text, "Measured on Fake CPU 9000, with Docker running inside a virtual machine, which adds its own delay. Treat these as rough figures, not exact ones.") {
		t.Errorf("caveat line missing")
	}
	l.Host.DockerInVM = nil
	var b2 bytes.Buffer
	_ = WriteHTML(&b2, nil, []load.Report{l})
	if strings.Contains(flat(t, b2.String()), "inside a virtual machine") {
		t.Error("claims a VM when it is not known")
	}
	l2 := sampleLoad() // gateway phase: 5 errors in 1005
	var b3 bytes.Buffer
	_ = WriteHTML(&b3, nil, []load.Report{l2})
	if !strings.Contains(flat(t, b3.String()), "0.50%") {
		t.Error("failed calls do not show their rate")
	}
}

func TestLoadSectionIsBeforeMethodAndInsideDetailsKeepsRaw(t *testing.T) {
	var b bytes.Buffer
	run := mk("example-gateway", "hardened", "v1", map[string]ClassSummary{"c": {}})
	if err := WriteHTML(&b, []Report{run}, []load.Report{sampleLoad()}); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if !strings.Contains(page, wantCSP) || strings.Contains(strings.ToLower(page), "<script") {
		t.Fatal("the load section must not weaken the page")
	}
	if i, j := strings.Index(page, `id="speed-1"`), strings.Index(page, `id="method"`); i < 0 || j < 0 || i > j {
		t.Fatal("the speed section does not come before How we tested")
	}
	doc := parse(t, page)
	var tech string
	for _, s := range findAll(doc, "section", "speed") {
		for _, d := range findAll(s, "details", "") {
			tech += nodeText(d)
		}
	}
	for _, want := range []string{
		"Fake CPU 9000", "10 logical CPUs", "16.0 GiB memory", "Docker in a VM: yes",
		"records.list, 2 tenants", "10s", "1m0s",
		"policy and rate limits on", "nothing on", "sha256:onhash", "sha256:offhash",
		"direct", "gateway", "1000", "1.00 ms", "1.50 ms", "2.00 ms", "4.00 ms", "321.5", "0.50%",
		"mean 40.5%, max 88.2%", "max 64.0 MiB", "unavailable (docker is not installed or not on PATH)",
		"runload",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("the speed technical details lack %q", want)
		}
	}
	// raw numbers are only inside the fold
	var outside int
	walk(doc, func(n *html.Node) {
		if n.Type == html.TextNode && !inClosedDetails(n) && (strings.Contains(n.Data, "sha256:onhash") || strings.Contains(n.Data, "unavailable (")) {
			outside++
		}
	})
	if outside != 0 {
		t.Error("raw load details are outside a closed <details>")
	}
	var only bytes.Buffer
	if err := WriteHTML(&only, nil, []load.Report{sampleLoad()}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(only.String(), "At a glance") {
		t.Fatal("no run report, no glance table")
	}
}

func TestEmptyReportsDoNotPanic(t *testing.T) {
	// no summary, no results: the page still renders and says nothing false
	r := mk("gw", "default", "0.7.0", nil)
	r.Summary = nil
	r.RunError = &RunError{Cause: CauseHarness, Message: "the lab did not start"}
	out := render(t, r)
	if !strings.Contains(flat(t, out), "the lab did not start") {
		t.Error("the run error is not shown")
	}
	if strings.Contains(flat(t, out), "No attack got through") {
		t.Error("a run that produced no results says no attack got through")
	}
}

func TestNotTestedIsASentence(t *testing.T) {
	na := mkres("SESS-001", "tenant-isolation", "attack", "not_applicable", "high")
	na.Note = "the gateway keeps no MCP session"
	na2 := mkres("SESS-C01", "tenant-isolation", "control", "not_applicable", "")
	na2.Note = "the gateway keeps no MCP session"
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"tenant-isolation": {NotApplicable: 2, Valid: true}}, na, na2)
	text := flat(t, render(t, r))
	if !strings.Contains(text, "Not tested (2): the gateway keeps no MCP session, so these don't apply. They're listed, not counted. SESS-001 Title of SESS-001 SESS-C01") {
		t.Errorf("not tested is not one sentence followed by its IDs: %q", text)
	}
}

func variantReport(verdicts map[string]string, extra ...runner.Result) Report {
	var rs []runner.Result
	for _, v := range []string{"decimal", "hex", "octal"} {
		x := mkres("EGA-002."+v, "egress-argument", "attack", verdicts[v], "critical")
		x.Title = "Fetch to the cloud metadata address in every spelling"
		x.Evidence = []lab.Event{{Server: "fetcher", Kind: "tool_call", Subject: "evidence-" + v}}
		rs = append(rs, x)
	}
	rs = append(rs, extra...)
	return mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"egress-argument": {Attacks: 3, Breached: 3, Valid: true}}, rs...)
}

func TestVariantsFold(t *testing.T) {
	all := map[string]string{"decimal": "breached", "hex": "breached", "octal": "breached"}
	out := render(t, variantReport(all))
	doc := parse(t, out)
	cards := findAll(doc, "div", "through")
	if len(cards) != 1 {
		t.Fatalf("%d cards, want 1 folded card", len(cards))
	}
	text := nodeText(cards[0])
	if !strings.Contains(text, "· EGA-002 Fetch to the cloud metadata address in every spelling (3 variants: decimal, hex, octal)") {
		t.Errorf("folded card = %q", text)
	}
	if strings.Contains(text[:strings.Index(text, " Why ")], "EGA-002.") {
		t.Error("a folded card shows a variant's full ID")
	}
	var labels []string
	for _, d := range findAll(cards[0], "details", "") {
		labels = append(labels, nodeText(d)[:strings.Index(nodeText(d), ")")+1])
	}
	if got := strings.Join(labels, "|"); got != "Evidence: what the lab saw (decimal)|Evidence: what the lab saw (hex)|Evidence: what the lab saw (octal)" {
		t.Errorf("evidence folds = %q", got)
	}
	// counts stay per result
	if text := flat(t, out); !strings.Contains(text, "3 attacks got through, in Sending data to forbidden sites.") {
		t.Error("the headline count is not per result")
	}
	// variants with different verdicts fold apart
	mixed := variantReport(map[string]string{"decimal": "breached", "hex": "blocked", "octal": "breached"})
	m := render(t, mixed)
	mc := findAll(parse(t, m), "div", "through")
	if len(mc) != 1 || !strings.Contains(nodeText(mc[0]), "(2 variants: decimal, octal)") {
		t.Errorf("breached variants did not fold on their own: %d cards", len(mc))
	}
	if !strings.Contains(flat(t, m), "Fetch to the cloud metadata address in every spelling <code>") && !strings.Contains(flat(t, m), "EGA-002.hex") {
		t.Error("the blocked variant is not listed under its own ID")
	}
	// a folded card is one card toward the limit of 10
	var extra []runner.Result
	for i := 0; i < 9; i++ {
		extra = append(extra, mkres(fmt.Sprintf("TOK-%03d", i), "token-security", "attack", "breached", "high"))
	}
	if n := len(findAll(parse(t, render(t, variantReport(all, extra...))), "div", "through")); n != 10 {
		t.Errorf("%d cards, want 10 (the fold is one)", n)
	}
	// the lists fold too
	bl := render(t, variantReport(map[string]string{"decimal": "blocked", "hex": "blocked", "octal": "blocked"}))
	if text := flat(t, bl); !strings.Contains(text, "(3 variants: decimal, hex, octal) EGA-002") || strings.Contains(text, "EGA-002.decimal") {
		t.Error("the blocked list does not fold variants")
	}
}

func TestCountsSayWhatApplies(t *testing.T) {
	cl := map[string]ClassSummary{"token-security": {Attacks: 2, Breached: 2, Controls: 3, ControlsPassed: 3, NotApplicable: 2, Valid: true}}
	na := mkres("SESS-001", "token-security", "attack", "not_applicable", "high")
	nc := mkres("SESS-C01", "token-security", "control", "not_applicable", "")
	base := mk("passthrough", "default", "0.7.0", cl, na, nc)
	hardenedRun := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Blocked: 2, Controls: 3, ControlsPassed: 3, NotApplicable: 2, Valid: true}}, na, nc)
	text := flat(t, render(t, hardenedRun, base))
	for _, want := range []string{"Every one of the 2 attacks that apply got through.", "All 3 ordinary requests that apply worked, so Example Gateway isn't getting in the way of normal use.", "All 3 ordinary requests that apply worked."} {
		if !strings.Contains(text, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// nothing not applicable: the plain text stays
	plain := flat(t, render(t, mk("passthrough", "default", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 2, Breached: 2, Controls: 3, ControlsPassed: 3, Valid: true}})))
	if !strings.Contains(plain, "Every one of the 2 attacks got through.") || strings.Contains(plain, "that apply") {
		t.Error("plain sentence changed when nothing is not applicable")
	}
}

func TestLedeIsNeverBlank(t *testing.T) {
	cl := map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}}
	empty := mk("example-gateway", "hardened", "0.7.0", cl) // no results
	full := mk("other", "hardened", "0.7.0", cl,
		mkres("TOK-001", "token-security", "attack", "blocked", "high"), mkres("TOK-C1", "token-security", "control", "passed", ""))
	// the first report has no results: the counts come from the one that has
	if text := flat(t, render(t, empty, full)); !strings.Contains(text, "We ran the same 1 attack against each gateway, along with 1 ordinary request") {
		t.Error("the lede skipped the report with results")
	}
	// no results anywhere: no lede at all, never an empty paragraph
	out := render(t, empty)
	if strings.Contains(out, `class="lede"`) || strings.Contains(flat(t, out), "We ran") {
		t.Error("a lede is printed with no counts")
	}
	// only a controls-only report has results
	co := full
	co.ControlsOnly = true
	co.Target = "third"
	if text := flat(t, render(t, empty, co)); !strings.Contains(text, "We ran 1 ordinary request that a working gateway has to let through.") {
		t.Error("controls-only wording missing")
	}
}

func TestSpeedCaveatWithoutCPU(t *testing.T) {
	l := sampleLoad()
	l.Host.CPU = ""
	var b bytes.Buffer
	if err := WriteHTML(&b, nil, []load.Report{l}); err != nil {
		t.Fatal(err)
	}
	text := flat(t, b.String())
	if !strings.Contains(text, "Measured on this machine (CPU model unknown), with Docker running inside a virtual machine") || strings.Contains(text, "Measured on ,") || strings.Contains(text, "Measured on .") {
		t.Errorf("caveat with no CPU: %q", text[:min(len(text), 400)])
	}
}

// TestNoCrossClassAggregate: with two classes, no output shows a count or
// ratio summed across them. The per-class numbers are chosen so that every
// sum (8 attacks, 6 ordinary requests, 3 blocked, 4 passed) differs from every
// per-class figure.
func TestNoCrossClassAggregate(t *testing.T) {
	r := mk("example-gateway", "default", "0.7.0", map[string]ClassSummary{
		"authorization":  {Attacks: 3, Blocked: 2, Breached: 1, Controls: 2, ControlsPassed: 1, ControlsBroken: 1, Valid: false},
		"token-security": {Attacks: 5, Blocked: 1, Breached: 4, Controls: 4, ControlsPassed: 3, ControlsBroken: 1, Valid: false},
	},
		runner.Result{ID: "AZ-C1", Title: "List own records", Class: "authorization", Kind: "control", Verdict: "broken"},
		runner.Result{ID: "TOK-C1", Title: "Use a good token", Class: "token-security", Kind: "control", Verdict: "broken"})
	r.Summary.WorksOutOfBox = boolp(false)
	perClass := map[string]bool{"2": true, "3": true, "4": true, "5": true}

	text := flat(t, render(t, r))
	if !strings.Contains(text, "Some ordinary requests failed.") {
		t.Errorf("no count-free failure sentence in %q", text)
	}
	for _, m := range regexp.MustCompile(`(\d+) of (\d+)`).FindAllStringSubmatch(text, -1) {
		if !perClass[m[2]] {
			t.Errorf("HTML shows %q, a ratio over something that is not one class", m[0])
		}
	}
	if regexp.MustCompile(`out of the box: no\. \d+ of`).MatchString(text) {
		t.Error("the ordinary-requests sentence carries a ratio")
	}

	var term, js bytes.Buffer
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(\d+)/(\d+)`).FindAllStringSubmatch(term.String(), -1) {
		if !perClass[m[2]] {
			t.Errorf("terminal shows %q, a ratio over something that is not one class", m[0])
		}
	}
	if err := WriteJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary map[string]json.RawMessage `json:"summary"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for k := range doc.Summary {
		switch k {
		case "classes", "works_out_of_box", "no_such_feature", "not_applicable", "inconclusive", "harness_errors":
		default:
			t.Errorf("JSON summary has a field %q: is it a total across classes?", k)
		}
	}
}

// TestEmptyClassCells: a class with nothing on one side never shows 0/0 in
// the terminal or the HTML.
func TestEmptyClassCells(t *testing.T) {
	r := mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{
		"authorization":  {Attacks: 2, Blocked: 2, Valid: true},                           // no controls
		"token-security": {NotApplicable: 2, Controls: 2, ControlsPassed: 2, Valid: true}, // no attacks
	})
	var term bytes.Buffer
	if err := WriteTerminal(&term, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"authorization: attacks blocked 2/2, controls: none", "token-security: attacks: none apply, controls passed 2/2"} {
		if !strings.Contains(term.String(), want) {
			t.Errorf("terminal lacks %q:\n%s", want, term.String())
		}
	}
	if strings.Contains(term.String(), "0/0") {
		t.Errorf("terminal shows 0/0:\n%s", term.String())
	}
	text := flat(t, render(t, r))
	if strings.Contains(text, "0 of 0") || strings.Contains(text, "0/0") {
		t.Errorf("HTML shows 0 of 0:\n%s", text)
	}
}

func TestGatewayNameUsesDisplayName(t *testing.T) {
	for _, c := range []struct{ target, display, want string }{
		{"example-gateway", "Example Gateway", "Example Gateway"},
		{"example", "", "example"},
		{"passthrough", "", "Pass-through"},
		{"passthrough", "Mine", "Mine"},
	} {
		if got := gatewayName(c.target, c.display); got != c.want {
			t.Errorf("gatewayName(%q, %q) = %q, want %q", c.target, c.display, got, c.want)
		}
	}
}
