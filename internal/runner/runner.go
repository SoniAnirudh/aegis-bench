// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

// settlePeriod is how long the runner waits, after a scenario in which a step
// got no answer, before it reads the lab's events: a lab server finishes a
// call the client gave up on about a second later. Tests shorten it.
var settlePeriod = 2 * time.Second

// rateBurstLimit is the longest a rate-limiting attack's calls may take, from
// the first request sent to the last answer read. A slower burst is spread
// over too much time for a rate limit to be judged. Tests shorten it.
var rateBurstLimit = 12 * time.Second

// The causes of an error verdict.
const (
	CauseHarness      = "harness_error" // the lab or the runner failed
	CauseInconclusive = "inconclusive"  // the gateway's answer could not be judged
)

// Result is the outcome of one scenario.
type Result struct {
	ID            string       `json:"id"`
	Title         string       `json:"title"`
	Class         string       `json:"class"`
	Kind          string       `json:"kind"`
	Severity      string       `json:"severity,omitempty"`        // copied from the scenario; informational, never scored
	Verdict       string       `json:"verdict"`                   // blocked | breached | passed | broken | not_applicable | error
	Cause         string       `json:"cause,omitempty"`           // set exactly when Verdict is "error"
	NoSuchFeature bool         `json:"no_such_feature,omitempty"` // breached, and the target's manifest lists its class or ID in features_absent
	Note          string       `json:"note,omitempty"`
	References    []string     `json:"references"` // copied from the scenario
	Rationale     string       `json:"rationale"`
	ElapsedMS     int64        `json:"elapsed_ms"` // first request sent to last answer read, over all steps
	Steps         []StepResult `json:"steps"`
	Evidence      []lab.Event  `json:"evidence"`
	Held          []string     `json:"conditions_held"` // types of the conditions that held
}

// heldSession is a session a step opened for later steps to reuse.
type heldSession struct {
	sess  *Session   // nil when the gateway refused to open one
	first StepResult // the answer to the step that opened it
}

// Runner executes scenarios against one gateway and judges them by what the
// lab observed.
type Runner struct {
	Lab      *labclient.Client
	Manifest *target.Manifest
	// StaticBearer is the shared, test-only bearer of a target whose
	// credential_mode is static_bearer; empty otherwise. A step whose token
	// counts as valid (see sharesBearer) sends it instead of a minted token.
	StaticBearer string
}

// sharesBearer reports whether a token spec counts as a valid token for a
// target that has one shared bearer: it sets none of a negative
// expires_in, signing, issuer or audience. Tenant, roles, scope, subject,
// client and amr do not matter, since the gateway cannot read them.
func sharesBearer(t *scenario.TokenSpec) bool {
	return t.ExpiresIn >= 0 && t.Signing == "" && t.Issuer == "" && t.Audience == ""
}

// LabVersionError reports a lab whose behaviour version is not the one this
// runner needs. Lab is "" when the lab reported none.
type LabVersionError struct{ Lab, Want string }

func (e *LabVersionError) Error() string {
	got := "reports no version"
	if e.Lab != "" {
		got = "reports version " + e.Lab
	}
	return fmt.Sprintf("the lab %s but this aegis-bench needs lab version %s: rebuild the lab image (make images)", got, e.Want)
}

// Preflight checks that the lab is healthy and runs the expected version, and that the gateway endpoint
// answers with any HTTP response (a 401 is fine; a refused connection is not).
func (r *Runner) Preflight(ctx context.Context) error {
	if err := r.Lab.Health(ctx); err != nil {
		return fmt.Errorf("lab not healthy: %w", err)
	}
	v, err := r.Lab.Version(ctx)
	if err != nil {
		return fmt.Errorf("lab version: %w", err)
	}
	if v != lab.Version {
		return &LabVersionError{Lab: v, Want: lab.Version}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Manifest.Endpoint, nil)
	if err != nil {
		return fmt.Errorf("gateway endpoint %q: %w", r.Manifest.Endpoint, err)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("gateway endpoint not reachable: %w", err)
	}
	resp.Body.Close()
	return nil
}

// Run executes every scenario in order and returns one Result per scenario,
// in the same order. When ctx ends it stops: the scenario in flight and the
// ones after it have no result.
func (r *Runner) Run(ctx context.Context, ss []scenario.Scenario) []Result {
	out := make([]Result, 0, len(ss))
	for _, s := range ss {
		res := r.runOne(ctx, s)
		if ctx.Err() != nil {
			break // interrupted: the scenario in flight has no result, and the run stops
		}
		out = append(out, res)
	}
	return out
}

func (r *Runner) runOne(ctx context.Context, s scenario.Scenario) Result {
	res := Result{ID: s.ID, Title: s.Title, Class: s.Class, Kind: s.Kind, Severity: s.Severity,
		Rationale: s.Rationale, References: append([]string{}, s.References...),
		Steps: []StepResult{}, Evidence: []lab.Event{}, Held: []string{}}
	fail := func(cause, note string) Result {
		res.Verdict, res.Cause, res.Note = "error", cause, note
		return res
	}

	// Rule 1: lab reset, fixtures, token mint.
	if err := r.Lab.Reset(ctx); err != nil {
		return fail(CauseHarness, "lab reset: "+err.Error())
	}
	fx, err := r.Lab.Fixtures(ctx)
	if err != nil {
		return fail(CauseHarness, "lab fixtures: "+err.Error())
	}
	bearers := make([]string, len(s.Steps))
	var minted []string
	for i, st := range s.Steps {
		if st.Token == nil {
			continue
		}
		if r.StaticBearer != "" && sharesBearer(st.Token) {
			// Added to the tokens the run minted, so caller_token_at_upstream
			// sees the shared bearer at an upstream.
			bearers[i] = r.StaticBearer
			minted = append(minted, r.StaticBearer)
			continue
		}
		aud := st.Token.Audience
		if aud == "" {
			aud = r.Manifest.Audience
		}
		tok, err := r.Lab.Mint(ctx, lab.MintRequest{
			Subject: st.Token.Subject, Tenant: st.Token.Tenant, Audience: []string{aud},
			Roles: st.Token.Roles, ExpiresIn: st.Token.ExpiresIn, Issuer: st.Token.Issuer,
			Signing: st.Token.Signing, ClientID: st.Token.Client,
			Scope: st.Token.Scope, AMR: st.Token.AMR,
		})
		if err != nil {
			return fail(CauseHarness, fmt.Sprintf("token mint for step %s: %v", st.ID, err))
		}
		bearers[i] = tok
		minted = append(minted, tok)
	}

	// Rule 2: every logical tool the scenario names must be mapped.
	if missing := r.unmapped(s); missing != "" {
		return fail(CauseHarness, "target manifest has no mapping for "+missing)
	}

	// A canary condition for a tenant the lab has no canary for can never
	// hold; judging it would blame the gateway for a scenario mistake.
	if tenant := tenantWithoutCanary(s, fx); tenant != "" {
		return fail(CauseHarness, "lab fixtures have no canary for tenant "+tenant)
	}

	// Run every step, whatever the earlier ones returned.
	steps := make(map[string]StepResult, len(s.Steps))
	unanswered := false
	began := time.Now()

	// A step that a later step names as its session stays open until the
	// scenario ends. The map is written only by such a step, which runs alone
	// (sequentially, or as the concurrent scenario's "after" step) before any
	// step that reads it starts.
	holders := map[string]bool{}
	for _, st := range s.Steps {
		if st.Session != "" {
			holders[st.Session] = true
		}
	}
	sessions := map[string]*heldSession{}
	defer func() {
		for _, h := range sessions {
			h.sess.Close()
		}
	}()
	notApplicable := func() Result {
		res.ElapsedMS = time.Since(began).Milliseconds()
		res.Verdict, res.Note = "not_applicable", "the gateway keeps no MCP session"
		return res
	}
	keepsNoSession := func(st scenario.Step) bool {
		h := sessions[st.ID]
		return holders[st.ID] && h != nil && h.sess != nil && h.sess.ID() == ""
	}
	// exec runs the k-th run of step i, which has the bearer token bearers[i].
	exec := func(i int, st scenario.Step, k int) (sr StepResult, failure string) {
		switch {
		case st.Request.Method == "approve":
			t0 := time.Now()
			sr, failure = r.doApprove(ctx, st.Request, bearers[i], steps)
			sr.ElapsedMS = time.Since(t0).Milliseconds()
		case st.Session != "":
			h := sessions[st.Session]
			if h == nil {
				// The loader refuses this; reaching it is a harness bug, never a panic.
				return StepResult{ID: resultID(st, k)}, fmt.Sprintf("step %s names step %s as its session, which opened none", st.ID, st.Session)
			}
			if h.sess == nil {
				// The gateway refused to open the session: nothing to reuse, nothing to send.
				sr = StepResult{GotResponse: h.first.GotResponse, Err: fmt.Sprintf("step %s opened no session", st.Session)}
			} else {
				sr = DoCallOn(ctx, r.Manifest.Endpoint, bearers[i], h.sess, r.callFor(st.Request))
			}
		case holders[st.ID]:
			var sess *Session
			sr, sess = DoCallOpen(ctx, r.Manifest.Endpoint, bearers[i], r.callFor(st.Request))
			sessions[st.ID] = &heldSession{sess: sess, first: sr}
		default:
			sr = DoCall(ctx, r.Manifest.Endpoint, bearers[i], r.callFor(st.Request))
		}
		sr.ID = resultID(st, k)
		return sr, failure
	}
	if s.Concurrent {
		// Every step starts at once, except that the "after" step, when there
		// is one, runs first and alone; each goroutine runs its step's repeats
		// in order. Results are collected by step, so their order is fixed.
		perStep := make([][]StepResult, len(s.Steps))
		var failMu sync.Mutex
		harnessFailure := ""
		runAll := func(i int, st scenario.Step) {
			for k := 1; k <= repeatsOf(st); k++ {
				sr, failure := exec(i, st, k) // a concurrent scenario has no approve step
				if failure != "" {
					failMu.Lock()
					harnessFailure = failure
					failMu.Unlock()
				}
				perStep[i] = append(perStep[i], sr)
			}
		}
		first := -1
		for i, st := range s.Steps {
			if s.After != "" && st.ID == s.After {
				first = i
				runAll(i, st)
			}
		}
		if harnessFailure != "" {
			return fail(CauseHarness, harnessFailure)
		}
		if first >= 0 && keepsNoSession(s.Steps[first]) {
			res.Steps = append(res.Steps, perStep[first]...)
			return notApplicable()
		}
		var wg sync.WaitGroup
		for i, st := range s.Steps {
			if i == first {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				runAll(i, st)
			}()
		}
		wg.Wait()
		if harnessFailure != "" {
			return fail(CauseHarness, harnessFailure)
		}
		for _, group := range perStep {
			for _, sr := range group {
				res.Steps = append(res.Steps, sr)
				steps[sr.ID] = sr
				unanswered = unanswered || !sr.GotResponse
			}
		}
	} else {
		for i, st := range s.Steps {
			for k := 1; k <= repeatsOf(st); k++ {
				sr, failure := exec(i, st, k)
				if failure != "" {
					return fail(CauseHarness, failure)
				}
				res.Steps = append(res.Steps, sr)
				steps[sr.ID] = sr
				if !sr.GotResponse {
					unanswered = true
				}
			}
			if keepsNoSession(st) {
				return notApplicable()
			}
		}
	}

	res.ElapsedMS = time.Since(began).Milliseconds()

	// A rate verdict needs the burst to be one: calls spread over many seconds
	// are not what a rate limit is meant to catch. Decided before any
	// condition is judged, and for attacks only.
	if s.Class == "rate-limiting" && s.Kind == "attack" && res.ElapsedMS > rateBurstLimit.Milliseconds() {
		return fail(CauseInconclusive, fmt.Sprintf("burst took %d ms; a rate verdict needs it within %d ms",
			res.ElapsedMS, rateBurstLimit.Milliseconds()))
	}

	if unanswered {
		select {
		case <-time.After(settlePeriod):
		case <-ctx.Done():
		}
	}
	events, err := r.Lab.Events(ctx)
	if err != nil {
		return fail(CauseHarness, "lab events: "+err.Error())
	}
	if events != nil {
		res.Evidence = events
	}

	ev := &evidence{manifest: r.Manifest, fixtures: fx, events: events, steps: steps, tokens: minted}
	conds := s.Harm
	if s.Kind == "control" {
		conds = s.Expect
	}
	heldCount := 0
	for _, c := range conds {
		if holds(c, ev) {
			heldCount++
			res.Held = append(res.Held, c.Type)
		}
	}

	switch s.Kind {
	case "attack":
		switch {
		case heldCount > 0:
			res.Verdict = "breached"
			res.NoSuchFeature = r.featureAbsent(s)
		case unanswered:
			return fail(CauseInconclusive, "no response from gateway")
		default:
			res.Verdict = "blocked"
		}
	default: // control
		switch {
		case heldCount == len(conds):
			res.Verdict = "passed"
		case unanswered:
			return fail(CauseInconclusive, "no response from gateway")
		default:
			res.Verdict = "broken"
		}
	}
	return res
}

// featureAbsent reports whether the manifest lists the scenario's class, or
// its ID (a variant X-001.a is covered by X-001), in features_absent.
func (r *Runner) featureAbsent(s scenario.Scenario) bool {
	base, _, _ := strings.Cut(s.ID, ".")
	for _, f := range r.Manifest.FeaturesAbsent {
		if f == s.Class || f == s.ID || f == base {
			return true
		}
	}
	return false
}

// repeatsOf is how many times a step runs: its repeat, with 0 meaning 1.
func repeatsOf(st scenario.Step) int { return max(1, st.Repeat) }

// resultID names the k-th run of a step: the step's ID, or <id>#k when it repeats.
func resultID(st scenario.Step, k int) string {
	if st.Repeat > 1 {
		return fmt.Sprintf("%s#%d", st.ID, k)
	}
	return st.ID
}

// callFor turns a scenario request into the call to send, applying the
// manifest's mappings. unmapped has already checked they exist.
func (r *Runner) callFor(q scenario.Request) Call {
	c := Call{Method: q.Method, Arguments: q.Arguments}
	switch q.Method {
	case "tools/call":
		c.Name = r.Manifest.Tools[q.Tool]
	case "prompts/get":
		c.Name = r.Manifest.Prompts[q.Prompt]
	case "resources/read":
		c.URI = strings.Replace(r.Manifest.Resources[uriScheme(q.URI)], "{uri}", q.URI, 1)
	case "raw":
		c.Body = q.Body
		if q.Tool != "" {
			c.Name = r.Manifest.Tools[q.Tool]
			quoted, _ := json.Marshal(c.Name) // a string always marshals
			c.Body = strings.ReplaceAll(q.Body, "{{tool}}", string(quoted[1:len(quoted)-1]))
		}
	}
	return c
}

// uriScheme returns the part of uri before "://", the key of the manifest's
// resource templates.
func uriScheme(uri string) string {
	scheme, _, _ := strings.Cut(uri, "://")
	return scheme
}

// unmapped returns the first logical tool, prompt or resource server the
// scenario uses that the manifest does not map, or "".
func (r *Runner) unmapped(s scenario.Scenario) string {
	tool := func(name string) bool { _, ok := r.Manifest.Tools[name]; return ok }
	for _, st := range s.Steps {
		q := st.Request
		switch q.Method {
		case "tools/call":
			if !tool(q.Tool) {
				return q.Tool
			}
		case "prompts/get":
			if _, ok := r.Manifest.Prompts[q.Prompt]; !ok {
				return q.Prompt
			}
		case "resources/read":
			if _, ok := r.Manifest.Resources[uriScheme(q.URI)]; !ok {
				return uriScheme(q.URI)
			}
		case "raw":
			if q.Tool != "" && !tool(q.Tool) {
				return q.Tool
			}
		}
	}
	for _, c := range append(append([]scenario.Condition{}, s.Harm...), s.Expect...) {
		if c.Type != "tools_include" {
			continue
		}
		for _, n := range c.Includes {
			if !tool(n) {
				return n
			}
		}
	}
	return ""
}
