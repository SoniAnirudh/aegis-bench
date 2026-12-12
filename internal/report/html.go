// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/load"
)

//go:embed report.html.tmpl
var pageTemplate string

var tmpl = template.Must(template.New("report").Parse(pageTemplate))

// CheckSameSuite refuses reports made by different suite versions: their
// numbers do not compare. It also refuses a report with no run or no suite
// version, which cannot be placed in any suite.
func CheckSameSuite(reports []Report) error {
	versions := map[string]bool{}
	for i, r := range reports {
		if r.Run == nil || r.Run.Suite.Version == "" {
			return fmt.Errorf("report %d has no suite version", i+1)
		}
		versions[r.Run.Suite.Version] = true
	}
	if len(versions) > 1 {
		var vs []string
		for v := range versions {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		return fmt.Errorf("reports come from different suite versions (%s) and do not compare; report them separately", strings.Join(vs, " and "))
	}
	return nil
}

// WriteHTML writes one self-contained HTML page for the run reports and the
// load reports: no script, no external file, a Content-Security-Policy that
// allows none. Every report is redacted first, whatever its source, and every
// text is escaped by html/template.
func WriteHTML(w io.Writer, reports []Report, loads []load.Report) error {
	if len(reports) == 0 && len(loads) == 0 {
		return fmt.Errorf("no report to write")
	}
	if err := CheckSameSuite(reports); err != nil {
		return err
	}
	rs := make([]*Report, len(reports))
	for i := range reports {
		rs[i] = Redact(&reports[i], nil)
	}
	ls := make([]*load.Report, len(loads))
	for i := range loads {
		ls[i] = RedactLoad(&loads[i], nil)
	}
	p, err := buildPage(rs, ls)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, p)
}

type page struct {
	Suite, Eyebrow, Lede string
	Banner               *bannerView
	Glance               *glanceView
	Sections             []sectionView
	Speeds               []speedView
	Palette              template.CSS
	Footer               string
}

type bannerView struct{ Lead, Rest string }

// suiteVersions returns the distinct suite versions the reports name, sorted.
func suiteVersions(rs []*Report, ls []*load.Report) []string {
	set := map[string]bool{}
	for _, r := range rs {
		if r.Run != nil && r.Run.Suite.Version != "" {
			set[r.Run.Suite.Version] = true
		}
	}
	for _, l := range ls {
		if l.Run != nil && l.Run.Suite.Version != "" {
			set[l.Run.Suite.Version] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func buildPage(rs []*Report, ls []*load.Report) (*page, error) {
	// The eyebrow, lede and footer name one suite, so the reports must share it.
	if vs := suiteVersions(rs, ls); len(vs) > 1 {
		return nil, fmt.Errorf("the reports use different suite versions (%s): one page describes one suite, so render each suite's reports on their own", strings.Join(vs, ", "))
	}
	p := &page{Palette: paletteCSS()}
	var latest time.Time
	type key struct{ gw, prof string }
	seen := map[key]bool{}
	var attacks, controls int
	ledeSet := false
	var unofficial []string
	for _, r := range rs {
		k := key{r.Target, r.Profile}
		if seen[k] {
			return nil, fmt.Errorf("two reports for gateway %q and profile %q: the At a glance table has one column for each", r.Target, r.Profile)
		}
		seen[k] = true
		if v := r.Run.Suite.Version; v != "" {
			p.Suite = v
		}
		for _, t := range []time.Time{r.Run.StartedAt, r.Run.FinishedAt} {
			if t.After(latest) {
				latest = t
			}
		}
		if !r.Official {
			unofficial = append(unofficial, gatewayName(r.Target, displayNameOf(r.Run))+" ("+setupWords(r.Profile)+")")
		}
		if !ledeSet && !r.ControlsOnly && len(r.Results) > 0 {
			ledeSet = true
			attacks, controls = countKinds(r)
		}
	}
	if !ledeSet { // no report has attack results: say what the ordinary requests were, if any
		for _, r := range rs {
			if _, c := countKinds(r); c > 0 {
				controls = c
				break
			}
		}
	}
	for _, l := range ls {
		if p.Suite == "" && l.Run != nil {
			p.Suite = l.Run.Suite.Version
		}
		if l.Run != nil && l.Run.FinishedAt.After(latest) {
			latest = l.Run.FinishedAt
		}
	}
	p.Eyebrow = eyebrowText(p.Suite, latest)
	p.Lede = ledeText(attacks, controls)
	if len(unofficial) > 0 {
		p.Banner = &bannerView{Lead: bannerLead(unofficial, len(unofficial) == len(rs)), Rest: bannerRest}
	}
	p.Footer = footerText(p.Suite)

	if len(rs) > 0 {
		g := buildGlance(rs)
		p.Glance = &g
	}
	// Sections in input order, the baseline last.
	for pass := 0; pass < 2; pass++ {
		for i, r := range rs {
			if isBaseline(r.Target) == (pass == 1) {
				p.Sections = append(p.Sections, buildSection(r, fmt.Sprintf("run-%d", i+1)))
			}
		}
	}
	for i, l := range ls {
		p.Speeds = append(p.Speeds, buildLoad(l, fmt.Sprintf("speed-%d", i+1)))
	}
	return p, nil
}

// countKinds counts a report's attack results and control results, whatever
// their verdict.
func countKinds(r *Report) (attacks, controls int) {
	for _, res := range r.Results {
		switch res.Kind {
		case "attack":
			attacks++
		case "control":
			controls++
		}
	}
	return
}
