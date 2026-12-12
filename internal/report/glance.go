// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import "sort"

type glanceView struct {
	Columns []glanceCol
	Rows    []glanceRow
}

type glanceCol struct{ Name, Setup string }

type glanceRow struct {
	Name, Question string
	Cells          []cell
}

// buildGlance is the At a glance table: a row for each group, a column for
// each report. The baseline gets no column when another report is on the
// page, because it fails everything by design and its column would only repeat the same row; alone, it keeps its column.
func buildGlance(rs []*Report) glanceView {
	var shown []*Report
	for _, r := range rs {
		if !isBaseline(r.Target) {
			shown = append(shown, r)
		}
	}
	if len(shown) == 0 {
		shown = rs
	}
	var g glanceView
	classSet := map[string]bool{}
	for _, gr := range groups {
		classSet[gr.Class] = true
	}
	var extra []string
	for _, r := range shown {
		g.Columns = append(g.Columns, glanceCol{Name: gatewayName(r.Target, displayNameOf(r.Run)), Setup: setupWords(r.Profile)})
		if r.Summary != nil {
			for c := range r.Summary.Classes {
				if !classSet[c] {
					classSet[c] = true
					extra = append(extra, c)
				}
			}
		}
	}
	sort.Strings(extra)
	rows := append([]group{}, groups...)
	for _, c := range extra {
		rows = append(rows, group{Class: c, Name: groupName(c)})
	}
	for _, gr := range rows {
		row := glanceRow{Name: gr.Name, Question: gr.Question}
		for _, r := range shown {
			row.Cells = append(row.Cells, reportCell(r, gr.Class))
		}
		g.Rows = append(g.Rows, row)
	}
	return g
}

func reportCell(r *Report, class string) cell {
	if r.RunError != nil || r.Summary == nil {
		return cell{Tone: toneNA, Line1: "Run failed", Line2: "no result"}
	}
	c, ok := r.Summary.Classes[class]
	if !ok {
		return cell{Tone: toneNA, Line1: "No attacks in this group"}
	}
	return classCell(c, r.ControlsOnly)
}
