// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"math"
	"regexp"
	"strconv"
	"testing"
)

// hexRGB parses #rrggbb.
func hexRGB(t *testing.T, s string) [3]float64 {
	t.Helper()
	if len(s) != 7 || s[0] != '#' {
		t.Fatalf("not a #rrggbb colour: %q", s)
	}
	var c [3]float64
	for i := range c {
		v, err := strconv.ParseUint(s[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("colour %q: %v", s, err)
		}
		c[i] = float64(v) / 255
	}
	return c
}

// luminance is the WCAG 2 relative luminance, written out here on purpose:
// the test does not share code with the page.
func luminance(c [3]float64) float64 {
	lin := func(v float64) float64 {
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c[0]) + 0.7152*lin(c[1]) + 0.0722*lin(c[2])
}

func contrast(t *testing.T, a, b string) float64 {
	la, lb := luminance(hexRGB(t, a)), luminance(hexRGB(t, b))
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestHeatMapContrast reads the palette from the page's own style sheet and
// checks every text colour the page puts on a background: at least 4.5:1.
func TestHeatMapContrast(t *testing.T) {
	out := render(t, mk("example-gateway", "hardened", "0.7.0", map[string]ClassSummary{"token-security": {Attacks: 1, Blocked: 1, Valid: true}}))
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`--([a-z-]+):\s*(#[0-9a-fA-F]{6})`).FindAllStringSubmatch(out, -1) {
		vars[m[1]] = m[2]
	}
	pairs := [][2]string{
		{"ink", "paper"}, {"ink", "wash"}, {"muted", "paper"}, {"muted", "wash"}, {"muted", "through-bg"}, {"ink", "info-bg"}, {"ink", "warn-bg"},
		{"good", "good-bg"}, {"warn", "warn-bg"}, {"bad", "bad-bg"}, {"na", "na-bg"},
		{"good", "paper"}, {"bad", "paper"}, {"bad", "through-bg"}, {"na", "paper"}, {"link", "paper"}, {"link", "info-bg"},
		{"crit-fg", "crit-bg"}, {"muted", "info-bg"},
	}
	for _, p := range pairs {
		fg, bg := vars[p[0]], vars[p[1]]
		if fg == "" || bg == "" {
			t.Errorf("the page defines no colour --%s or --%s", p[0], p[1])
			continue
		}
		if c := contrast(t, bg, fg); c < 4.5 {
			t.Errorf("text %s (%s) on %s (%s) has contrast %.2f, want at least 4.5", p[0], fg, p[1], bg, c)
		}
	}
}
