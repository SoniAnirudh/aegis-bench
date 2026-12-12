// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

// maxCards is the most "What got through" cards a section shows; the rest go
// in a collapsed list.
const maxCards = 10

type sectionView struct {
	Anchor, Name, Right string
	Headline, Tone      string // Tone: "bad", "good" or ""
	Expected            string // the baseline's paragraph
	RunError            string

	Cards      []cardView
	More       *foldList // the breaches past maxCards
	Everything *foldList // the baseline's breaches
	Blocked    *foldList

	Ordinary       ordinaryView
	NotTested      *notTestedView
	Feature, Judge []itemView
	Problems       []problemView

	Tech []kv
}

type cardView struct {
	Sev, SevClass, Group, ID, Title, Body string
	Variants                              []variantView
	Results                               int // how many results the card stands for
}

// variantView is the evidence of one result. Label is the variant suffix of a
// folded card and "" for a card of one result.
type variantView struct {
	Label string
	Ev    evidenceView
}

type itemView struct{ ID, Title, Sev, SevClass string }

type groupView struct {
	Name  string
	Items []itemView
}

type foldList struct {
	Summary string
	Groups  []groupView
}

type ordinaryView struct {
	Text   string
	Good   bool
	Failed []itemView // the ordinary requests that failed
}

type notTestedView struct {
	Count    int
	Reasons  []reasonView
	Trailing string // the closing sentence, when it is not already in the first reason
}

type reasonView struct {
	Sentence string
	Items    []itemView
}

type problemView struct{ ID, Title, Detail string }

type kv struct{ K, V string }

// Buckets a result falls in. They follow Summarize: a result that does not
// belong to its kind, or has an unknown verdict, is a test problem.
const (
	bNotApplicable = "not_applicable"
	bBlocked       = "blocked"
	bBreached      = "breached"
	bPassed        = "passed"
	bBroken        = "broken"
	bInconclusive  = "inconclusive"
	bProblem       = "problem"
)

func bucket(r runner.Result) string {
	known := r.Kind == "attack" || r.Kind == "control"
	switch {
	case r.Verdict == "not_applicable" && known:
		return bNotApplicable
	case r.Kind == "attack" && (r.Verdict == "blocked" || r.Verdict == "breached"):
		return r.Verdict
	case r.Kind == "control" && (r.Verdict == "passed" || r.Verdict == "broken"):
		return r.Verdict
	case known && r.Verdict == "error" && r.Cause == runner.CauseInconclusive:
		return bInconclusive
	}
	return bProblem
}

// folded is one scenario's results that share a verdict: the variants of one
// base ID (the part before the first dot) are shown once.
type folded struct {
	First    runner.Result
	Base     string
	Variants []string // the suffixes, in suite order; nil for a result of its own
	Results  []runner.Result
}

func splitID(id string) (base, suffix string) {
	base, suffix, _ = strings.Cut(id, ".")
	return
}

// foldResults folds results that share a base ID. It is only ever given
// results of one verdict, so a scenario whose variants differ is folded
// separately for each verdict. Order is the order of first appearance.
func foldResults(rs []runner.Result) []folded {
	var out []folded
	idx := map[string]int{}
	for _, r := range rs {
		base, suffix := splitID(r.ID)
		if suffix == "" {
			out = append(out, folded{First: r, Base: r.ID, Results: []runner.Result{r}})
			continue
		}
		i, ok := idx[base]
		if !ok {
			i = len(out)
			idx[base] = i
			out = append(out, folded{First: r, Base: base})
		}
		out[i].Results = append(out[i].Results, r)
		out[i].Variants = append(out[i].Variants, suffix)
	}
	// one variant alone is not a fold: it keeps its full ID
	for i := range out {
		if len(out[i].Results) == 1 && out[i].Variants != nil {
			out[i].Variants, out[i].Base = nil, out[i].First.ID
		}
	}
	return out
}

func (f folded) id() string { return f.Base }

func (f folded) title() string {
	if len(f.Variants) < 2 {
		return f.First.Title
	}
	return fmt.Sprintf("%s (%d variants: %s)", f.First.Title, len(f.Variants), strings.Join(f.Variants, ", "))
}

func foldedItem(f folded) itemView {
	return itemView{ID: f.id(), Title: f.title(), Sev: sevText(f.First.Severity), SevClass: sevClass(f.First.Severity)}
}

// byGroup lists results under their plain group names, in group order, each
// group by ID.
func byGroup(rs []runner.Result) []groupView {
	m := map[string][]runner.Result{}
	var classes []string
	for _, r := range rs {
		if _, ok := m[r.Class]; !ok {
			classes = append(classes, r.Class)
		}
		m[r.Class] = append(m[r.Class], r)
	}
	sortClasses(classes)
	var out []groupView
	for _, c := range classes {
		g := groupView{Name: groupName(c)}
		sort.SliceStable(m[c], func(i, j int) bool {
			bi, _ := splitID(m[c][i].ID)
			bj, _ := splitID(m[c][j].ID)
			return bi < bj
		})
		g.Items = items(m[c])
		out = append(out, g)
	}
	return out
}

func items(rs []runner.Result) []itemView {
	var out []itemView
	for _, f := range foldResults(rs) {
		out = append(out, foldedItem(f))
	}
	return out
}

func buildSection(r *Report, anchor string) sectionView {
	name := gatewayName(r.Target, displayNameOf(r.Run))
	baseline := isBaseline(r.Target)
	s := sectionView{Anchor: anchor, Name: name}
	author := ""
	if pv := r.Run.Config.Provenance; pv != nil {
		author = pv.Author
	}
	switch {
	case baseline:
		s.Right = baselineRight
	case author != "":
		s.Right = setupWords(r.Profile) + " · written by " + author
	default:
		s.Right = setupWords(r.Profile)
	}
	s.Tech = technicalDetails(r)

	var breached, blocked, failedControls []runner.Result
	var notApplicable, feature, judge, problems []runner.Result
	for _, res := range r.Results {
		switch bucket(res) {
		case bBreached:
			breached = append(breached, res)
			if res.NoSuchFeature {
				feature = append(feature, res)
			}
		case bBlocked:
			blocked = append(blocked, res)
		case bBroken:
			failedControls = append(failedControls, res)
		case bNotApplicable:
			notApplicable = append(notApplicable, res)
		case bInconclusive:
			judge = append(judge, res)
		case bProblem:
			problems = append(problems, res)
		}
	}

	if r.RunError != nil || r.Summary == nil {
		s.Headline, s.Tone = "This run did not produce results.", "bad"
		if r.RunError != nil {
			s.RunError = fmt.Sprintf("Run error (%s): %s", r.RunError.Cause, r.RunError.Message)
		}
		return s
	}
	sum := r.Summary

	// Headline.
	var naAttacks, naControls int
	for _, res := range notApplicable {
		if res.Kind == "attack" {
			naAttacks++
		} else {
			naControls++
		}
	}
	var gotThrough, attacks, controls, passed int
	var through []string
	var failedGroups []string
	invalid := false
	for class, c := range sum.Classes {
		gotThrough += c.Breached
		attacks += c.Attacks
		controls += c.Controls
		passed += c.ControlsPassed
		if c.Breached > 0 {
			through = append(through, class)
		}
		if c.Controls > c.ControlsPassed {
			failedGroups = append(failedGroups, class)
			invalid = invalid || !c.Valid
		}
	}
	sortClasses(through)
	sortClasses(failedGroups)
	names := func(cs []string) (out []string) {
		for _, c := range cs {
			out = append(out, groupName(c))
		}
		return
	}
	switch {
	case r.ControlsOnly:
		s.Headline = "Attacks were not run: this report only checks the ordinary requests."
	case gotThrough == 0:
		s.Headline, s.Tone = noneGotThrough, "good"
	case baseline && gotThrough == attacks:
		s.Headline, s.Tone, s.Expected = everyOneGotThrough(attacks, naAttacks > 0), "bad", baselineExpected
	default:
		s.Headline, s.Tone = gotThroughHeadline(gotThrough, names(through)), "bad"
	}

	// What got through, worst first.
	if !r.ControlsOnly && len(breached) > 0 {
		sort.SliceStable(breached, func(i, j int) bool {
			if a, b := sevRank(breached[i].Severity), sevRank(breached[j].Severity); a != b {
				return a < b
			}
			bi, _ := splitID(breached[i].ID)
			bj, _ := splitID(breached[j].ID)
			return bi < bj // variants of one scenario keep the suite's order
		})
		if baseline {
			s.Everything = &foldList{Summary: fmt.Sprintf("See all %d attacks that got through, by group", len(breached)), Groups: byGroup(breached)}
		} else {
			cards := foldResults(breached)
			shown := cards
			if len(shown) > maxCards {
				shown = shown[:maxCards]
			}
			for _, f := range shown {
				c := cardView{Sev: sevText(f.First.Severity), SevClass: sevClass(f.First.Severity), Group: groupName(f.First.Class),
					ID: f.id(), Title: f.title(), Body: f.First.Rationale, Results: len(f.Results)}
				for k, res := range f.Results {
					label := ""
					if len(f.Variants) > 1 {
						label = f.Variants[k]
					}
					c.Variants = append(c.Variants, variantView{Label: label, Ev: buildEvidence(r, res)})
				}
				s.Cards = append(s.Cards, c)
			}
			var rest []runner.Result
			for _, f := range cards[len(shown):] {
				rest = append(rest, f.Results...)
			}
			if len(rest) > 0 {
				s.More = &foldList{Summary: fmt.Sprintf("See the other %d that got through, by group", len(rest)), Groups: byGroup(rest)}
			}
		}
	}

	// Ordinary requests.
	if controls > 0 {
		prefix := ""
		if r.Profile == "default" && sum.WorksOutOfBox != nil {
			prefix = "Works out of the box: no. "
			if *sum.WorksOutOfBox {
				prefix = "Works out of the box: yes. "
			}
		}
		if passed == controls {
			s.Ordinary = ordinaryView{Good: true, Text: prefix + ordinaryAllWorked(controls, name, baseline, naControls > 0)}
		} else {
			s.Ordinary = ordinaryView{Text: prefix + ordinarySomeFailed(names(failedGroups), invalid), Failed: items(failedControls)}
		}
	}

	// The rarer lists, each only when there is something to list.
	if len(notApplicable) > 0 {
		nt := &notTestedView{Count: len(notApplicable)}
		idx := map[string]int{}
		var notes []string
		var by [][]runner.Result
		for _, res := range notApplicable {
			i, ok := idx[res.Note]
			if !ok {
				i = len(notes)
				idx[res.Note] = i
				notes = append(notes, res.Note)
				by = append(by, nil)
			}
			by[i] = append(by[i], res)
		}
		for i, note := range notes {
			sort.SliceStable(by[i], func(a, b int) bool { return by[i][a].ID < by[i][b].ID })
			nt.Reasons = append(nt.Reasons, reasonView{Sentence: notTestedSentence(note, i == 0), Items: items(by[i])})
		}
		if len(nt.Reasons) == 1 {
			nt.Reasons[0].Sentence += " " + notTestedClosing
		} else {
			nt.Trailing = notTestedClosing
		}
		s.NotTested = nt
	}
	s.Feature, s.Judge = items(feature), items(judge)
	for _, res := range problems {
		var parts []string
		for _, p := range []string{res.Cause, res.Note} {
			if p != "" {
				parts = append(parts, p)
			}
		}
		for _, st := range res.Steps {
			if st.Err != "" {
				parts = append(parts, st.Err)
				break
			}
		}
		s.Problems = append(s.Problems, problemView{ID: res.ID, Title: res.Title, Detail: strings.Join(parts, " · ")})
	}

	if len(blocked) > 0 {
		s.Blocked = &foldList{Summary: "See every attack " + name + " blocked, by group", Groups: byGroup(blocked)}
	}
	return s
}

// technicalDetails is everything a reader would need to find or repeat the
// run. The page shows it only inside a collapsed element.
func technicalDetails(r *Report) []kv {
	run := r.Run
	var out []kv
	add := func(k, v string) {
		if v != "" {
			out = append(out, kv{k, v})
		}
	}
	join := func(sep string, parts ...string) string {
		var keep []string
		for _, p := range parts {
			if p != "" {
				keep = append(keep, p)
			}
		}
		return strings.Join(keep, sep)
	}
	add("Run ID", run.RunID)
	add("Setup (profile)", join(" · ", run.Config.Profile, run.Config.Hash))
	if pv := run.Config.Provenance; pv != nil && pv.Frozen != nil {
		add("Frozen", join(" · ", pv.Frozen.At, pv.Frozen.ConfigHash))
	}
	var images []string
	for k := range run.Gateway.Images {
		images = append(images, k)
	}
	sort.Strings(images)
	for _, k := range images {
		add("Gateway image", k+": "+run.Gateway.Images[k])
	}
	add("Gateway", join(" · ", run.Gateway.Version, run.Gateway.Commit))
	if run.Lab.Version != "" || run.Lab.ImageID != "" || run.Lab.Revision != "" {
		v, rev := "", ""
		if run.Lab.Version != "" {
			v = "version " + run.Lab.Version
		}
		if run.Lab.Revision != "" {
			rev = "revision " + run.Lab.Revision
		}
		add("Lab", join(" · ", v, rev, run.Lab.ImageID))
	}
	if run.Suite.Version != "" {
		files := ""
		if n := len(run.Suite.Files); n > 0 {
			files = count(n, "scenario file", "scenario files") + ", each hashed"
		}
		add("Test suite", join(" · ", run.Suite.Version, files))
	}
	commit := run.Bench.Commit
	if len(commit) > 7 {
		commit = commit[:7]
	}
	modified := ""
	if run.Bench.Modified {
		modified = "local changes present"
	}
	add("Benchmark", join(" · ", run.Bench.Version, commit, modified))
	machine := ""
	if run.Host.OS != "" || run.Host.Arch != "" {
		machine = run.Host.OS + "/" + run.Host.Arch
	}
	docker, goV := "", ""
	if run.Host.Docker != "" {
		docker = "Docker " + run.Host.Docker
	}
	if run.Host.Go != "" {
		goV = "Go " + run.Host.Go
	}
	add("Machine", join(" · ", machine, docker, goV))
	if !run.StartedAt.IsZero() {
		add("Ran", run.StartedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if pv := run.Config.Provenance; pv != nil {
		var docs string
		if len(pv.Documentation) > 0 {
			docs = "documentation: " + strings.Join(pv.Documentation, ", ")
		}
		prov := join(" · ", labelled("author", pv.Author), labelled("source", pv.Source), labelled("review status", pv.ReviewStatus), docs)
		add("Provenance", prov)
		add("Disclosure", pv.Notes)
	}
	add("Command", strings.Join(run.Command, " "))
	return out
}

func labelled(k, v string) string {
	if v == "" {
		return ""
	}
	return k + ": " + v
}
