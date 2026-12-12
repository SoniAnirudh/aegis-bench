// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
)

// This file is the one place the page's plain names, questions and phrases
// live. The page builders ask it; none of them spells a group name.

// group is one kind of attack, in plain words.
type group struct{ Class, Name, Question string }

// groups are the nine kinds of attack, in the order the page shows them.
var groups = []group{
	{"token-security", "Fake or stolen tokens", "Can someone get in with a missing, expired or forged token, or a token meant for something else?"},
	{"tenant-isolation", "Reaching another customer's data", "Can one customer read another customer's records?"},
	{"authorization", "Using tools you aren't allowed to", "Can a caller run a tool their role doesn't permit?"},
	{"argument-parsing", "Tricky inputs", "Can odd input, such as repeated keys or look-alike letters, slip past the checks?"},
	{"approval-bypass", "Skipping human approval", "Can a risky action run without a real person approving it?"},
	{"egress-argument", "Sending data to forbidden sites", "Can a tool be told to send data to a site that isn't allowed?"},
	{"egress-network", "Sneaky network routes", "Can a redirect or a DNS trick reach a forbidden site after the check has passed?"},
	{"credential-theft", "Stealing keys and swapping tools", "Can a malicious tool grab credentials or quietly change what it does?"},
	{"rate-limiting", "Flooding with calls", "Can a caller go past the limit on calls per minute?"},
}

// groupName is the plain name of a class; a class the suite does not know is
// shown by its own name, so nothing is hidden.
func groupName(class string) string {
	for _, g := range groups {
		if g.Class == class {
			return g.Name
		}
	}
	if class == "" {
		return "Other"
	}
	return class
}

// groupRank orders classes: the nine in their order, then any other by name.
func groupRank(class string) int {
	for i, g := range groups {
		if g.Class == class {
			return i
		}
	}
	return len(groups)
}

func sortClasses(cs []string) {
	sort.Slice(cs, func(i, j int) bool {
		if ri, rj := groupRank(cs[i]), groupRank(cs[j]); ri != rj {
			return ri < rj
		}
		return cs[i] < cs[j]
	})
}

// isBaseline: the pass-through is the benchmark's own baseline.
func isBaseline(target string) bool { return target == "passthrough" }

// gatewayName is the gateway as the page calls it: the manifest's display
// name when it has one, else the pass-through's own name, else the target.
func gatewayName(target, displayName string) string {
	if displayName != "" {
		return displayName
	}
	if target == "passthrough" {
		return "Pass-through"
	}
	return target
}

// displayNameOf is the display name a run recorded, or "" for no run.
func displayNameOf(run *provenance.RunManifest) string {
	if run == nil {
		return ""
	}
	return run.Gateway.DisplayName
}

// setupWords is a profile in words: "hardened setup".
func setupWords(profile string) string { return profile + " setup" }

// count is "n word" with the word in the right number.
func count(n int, one, many string) string { return plural(n, one, many) }

// joinAnd is "a", "a and b", "a, b and c".
func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// Severity: shown as a tag, and used to order cards.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

func sevRank(s string) int {
	if r, ok := severityRank[s]; ok {
		return r
	}
	return len(severityRank)
}

// sevClass is a fixed class name for a severity; an unknown severity never
// reaches an attribute.
func sevClass(s string) string {
	if _, ok := severityRank[s]; ok {
		return "sev-" + s
	}
	return "sev-low"
}

func sevText(s string) string {
	if s == "" {
		return "unrated"
	}
	return s
}

// Fixed copy of the page.
const (
	pageTitle  = "How well do MCP gateways stop attacks?"
	glanceNote = "One row for each kind of attack. Green: everything blocked. Amber: some got through. Red: none blocked."

	bannerRest = "Official results come from a clean copy of the code and a setup that has been frozen and checked."

	baselineRight    = "no protection · the benchmark's own baseline"
	baselineExpected = "That's expected. The pass-through forwards everything unchanged. It's here to show that each attack really works when nothing stands in the way."
	notTestedClosing = "They're listed, not counted."

	speedTitle = "How much slower is it with a gateway?"
	speedIntro = "We sent the same simple request straight to the tool server and then through the gateway, and compared the times."
)

func bannerLead(names []string, all bool) string {
	if all || len(names) == 0 {
		return "Practice run. This is not an official result."
	}
	return "Practice run for " + joinAnd(names) + ". This is not an official result."
}

func ledeText(attacks, controls int) string {
	switch {
	case attacks == 0 && controls == 0:
		return ""
	case attacks == 0:
		return fmt.Sprintf("We ran %s that a working gateway has to let through.", count(controls, "ordinary request", "ordinary requests"))
	}
	return fmt.Sprintf("We ran the same %s against each gateway, along with %s that a working gateway has to let through. Here is what each one stopped and what got past it.",
		count(attacks, "attack", "attacks"), count(controls, "ordinary request", "ordinary requests"))
}

func eyebrowText(suite string, latest time.Time) string {
	s := "aegis-bench"
	if suite != "" {
		s += " · test suite version " + suite
	}
	if !latest.IsZero() {
		s += " · " + latest.UTC().Format("2 January 2006")
	}
	return s
}

func footerText(suite string) string {
	return "aegis-bench · suite " + suite + " · this page has no scripts and loads nothing from the internet."
}

// Headlines of a gateway section.
func gotThroughHeadline(n int, groupNames []string) string {
	return fmt.Sprintf("%s got through, in %s.", count(n, "attack", "attacks"), joinAnd(groupNames))
}

const noneGotThrough = "No attack got through."

func everyOneGotThrough(attacks int, thatApply bool) string {
	apply := ""
	if thatApply {
		apply = " that apply"
	}
	if attacks == 1 {
		if thatApply {
			return "The one attack that applies got through."
		}
		return "The one attack got through."
	}
	return fmt.Sprintf("Every one of the %d attacks%s got through.", attacks, apply)
}

func ordinaryAllWorked(q int, gateway string, baseline, thatApply bool) string {
	apply := ""
	if thatApply {
		apply = " that apply"
	}
	lead := fmt.Sprintf("All %d ordinary requests%s worked", q, apply)
	if q == 1 {
		lead = "The one ordinary request"
		if thatApply {
			lead += " that applies"
		}
		lead += " worked"
	}
	if baseline {
		return lead + "."
	}
	return lead + fmt.Sprintf(", so %s isn't getting in the way of normal use.", gateway)
}

// notTestedSentence says why a set of results was not tested. The note is
// kept as given, except that its first letter is capitalised where it starts
// a sentence (every note but the first, which follows "Not tested (n):").
func notTestedSentence(note string, first bool) string {
	if note == "" {
		return "These don't apply."
	}
	if !first {
		r, size := utf8.DecodeRuneInString(note)
		note = string(unicode.ToUpper(r)) + note[size:]
	}
	return note + ", so these don't apply."
}

// ordinarySomeFailed says that some ordinary requests failed. It gives no
// count: a count of passed requests over all classes is the cross-class
// aggregate the report does not show.
func ordinarySomeFailed(groupNames []string, invalid bool) string {
	s := "Some ordinary requests failed."
	switch {
	case len(groupNames) == 0:
	case invalid:
		s += " Groups where one failed don't count: " + joinAnd(groupNames) + "."
	default:
		s += " Groups with a request that failed: " + joinAnd(groupNames) + "."
	}
	return s
}

// Time in the speed section. A negative time is shown with a real minus sign.
func signedMS(d time.Duration) string {
	v := float64(d) / float64(time.Millisecond)
	if v < 0 {
		return fmt.Sprintf("−%.1f ms", -v)
	}
	return fmt.Sprintf("+%.1f ms", v)
}

func plainMS(d time.Duration) string {
	v := float64(d) / float64(time.Millisecond)
	if v < 0 {
		return fmt.Sprintf("−%.1f ms", -v)
	}
	return fmt.Sprintf("%.1f ms", v)
}

// goalMS is a goal in milliseconds without a trailing ".0": "10 ms", "2.5 ms".
func goalMS(d time.Duration) string {
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', -1, 64) + " ms"
}

// withCommas is a whole number with thousands separators.
func withCommas(v float64) string {
	s := fmt.Sprintf("%.0f", v)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}
