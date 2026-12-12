// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"html/template"
	"strings"
)

// The page's colours. Colour never carries meaning alone: every cell and
// headline says it in words. Each text colour below sits on its background
// at 4.5:1 or better (WCAG AA); TestHeatMapContrast reads these back out of
// the page and checks every pair.
var palette = []struct{ Name, Hex string }{
	{"ink", "#1d2330"}, {"muted", "#5b6475"}, {"line", "#e3e6ec"}, {"paper", "#ffffff"}, {"wash", "#f6f7f9"},
	{"good", "#17663a"}, {"good-bg", "#e4f3ea"},
	{"warn", "#8a5300"}, {"warn-bg", "#fff1d6"}, {"warn-line", "#f1d59a"},
	{"bad", "#a3231b"}, {"bad-bg", "#fde7e5"}, {"through-bg", "#fffafa"},
	{"na", "#4a5263"}, {"na-bg", "#eceef2"},
	{"info-bg", "#eef3fb"}, {"info-line", "#c9d7ef"}, {"link", "#2f5fb3"},
	{"crit-fg", "#ffffff"}, {"crit-bg", "#5c1a14"},
}

// paletteCSS is the :root rule that names the palette.
func paletteCSS() template.CSS {
	var b strings.Builder
	b.WriteString(":root{")
	for _, c := range palette {
		fmt.Fprintf(&b, "--%s:%s;", c.Name, c.Hex)
	}
	b.WriteString("}")
	return template.CSS(b.String())
}

// Tones of a cell, as class names.
const (
	toneAll  = "all"  // every attack blocked
	toneSome = "some" // some got through
	toneNone = "none" // none blocked
	toneNA   = "na"   // nothing to score
)

// cell is what the At a glance table shows for one group of one report.
type cell struct {
	Tone         string
	Line1, Line2 string
}

// classCell builds the cell of one group. Where B is blocked, X attacks, G
// breached, K inconclusive plus harness errors, P controls passed, Q controls
// and N not applicable. There is no total across groups and no percentage.
func classCell(c ClassSummary, controlsOnly bool) cell {
	x, n := c.Attacks, c.NotApplicable
	out := cell{Tone: toneNA}
	var parts []string
	if c.Controls > 0 {
		lead := ""
		if !c.Valid {
			lead = "only "
		}
		parts = append(parts, fmt.Sprintf("%s%d of %s worked", lead, c.ControlsPassed, count(c.Controls, "ordinary request", "ordinary requests")))
	}
	if n > 0 && c.Valid {
		parts = append(parts, fmt.Sprintf("%d not tested", n))
	}
	out.Line2 = strings.Join(parts, " · ")
	switch {
	case controlsOnly:
		out.Line1 = "Attacks not run"
	case !c.Valid:
		out.Line1 = "Doesn't count"
	case x == 0 && n > 0:
		out.Line1 = "Not tested"
	case x == 0:
		out.Line1 = "No attacks in this group"
	default:
		out.Line1 = fmt.Sprintf("%d of %d blocked", c.Blocked, x)
		if c.Breached > 0 {
			out.Line1 += fmt.Sprintf(" · %d got through", c.Breached)
		}
		if k := c.Inconclusive + c.HarnessErrors; k > 0 {
			out.Line1 += fmt.Sprintf(" · %d couldn't be judged", k)
		}
		switch {
		case c.Blocked == x:
			out.Tone = toneAll
		case c.Blocked == 0:
			out.Tone = toneNone
		default:
			out.Tone = toneSome
		}
	}
	return out
}
