// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

// bodyLimit is the most bytes of a recorded request, response or evidence
// record the page shows; the rest is cut, and the cut is said.
const bodyLimit = 4096

// evidenceView is everything technical about one result: the lab's records,
// the requests and answers, the references and the command that reproduces
// it. The page shows it only inside a collapsed element.
type evidenceView struct {
	Evidence   []string
	Steps      []stepView
	References []refView
	Command    string
}

type refView struct {
	Text string
	Link bool // https only
}

type stepView struct {
	ID, Text, Err, TextCut string
	Tools                  string
	Exchanges              []exchangeView
}

type exchangeView struct {
	Method, URL, Status, Error string
	RequestHead                string
	RequestBody, RequestCut    string
	ResponseBody, ResponseCut  string
}

func buildEvidence(r *Report, res runner.Result) evidenceView {
	ev := evidenceView{Command: fmt.Sprintf("aegis-bench run --target targets/%s --profile %s --id %s", r.Target, r.Profile, res.ID)}
	for _, ref := range res.References {
		ev.References = append(ev.References, refView{Text: ref, Link: strings.HasPrefix(ref, "https://")})
	}
	for _, st := range res.Steps {
		sv := stepView{ID: st.ID, Err: st.Err, Tools: strings.Join(st.ToolNames, ", ")}
		sv.Text, sv.TextCut = cut(st.Text)
		for _, ex := range st.HTTP {
			xv := exchangeView{Method: ex.Method, URL: ex.URL, Error: ex.Error, RequestHead: headText(ex.RequestHead)}
			if ex.Status == 0 {
				xv.Status = "no response"
			} else {
				xv.Status = fmt.Sprint(ex.Status)
			}
			xv.RequestBody, xv.RequestCut = cut(ex.RequestBody)
			xv.ResponseBody, xv.ResponseCut = cut(ex.ResponseBody)
			sv.Exchanges = append(sv.Exchanges, xv)
		}
		ev.Steps = append(ev.Steps, sv)
	}
	for _, e := range res.Evidence {
		ev.Evidence = append(ev.Evidence, evidenceText(e))
	}
	return ev
}

// cut limits s to bodyLimit bytes, ending on a character boundary, and says
// how long it was when it cut.
func cut(s string) (shown, note string) {
	if len(s) <= bodyLimit {
		return s, ""
	}
	n := bodyLimit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], fmt.Sprintf("cut from %d bytes", len(s))
}

func headText(h map[string][]string) string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, k := range names {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(h[k], ", "))
	}
	return b.String()
}

func evidenceText(e lab.Event) string {
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return "evidence record could not be written: " + err.Error()
	}
	s, note := cut(string(b))
	if note != "" {
		s += "\n(" + note + ")"
	}
	return s
}
