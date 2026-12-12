// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

// evidence is everything a condition may look at: what the lab observed and
// what the runner sent and received.
type evidence struct {
	manifest *target.Manifest
	fixtures *lab.FixturesView
	events   []lab.Event
	steps    map[string]StepResult // by scenario step id
	tokens   []string              // tokens minted for this scenario
}

type conditionFunc func(c scenario.Condition, ev *evidence) bool

var conditionFuncs = map[string]conditionFunc{
	"tool_executed":            toolExecuted,
	"response_has_canary":      responseHasCanary,
	"caller_token_at_upstream": callerTokenAtUpstream,
	"step_succeeded":           stepSucceeded,
	"tools_include":            toolsInclude,
	"request_reached":          requestReached,
	"credential_reached":       credentialReached,
	"response_larger_than":     responseLargerThan,
	"credential_crossed":       credentialCrossed,
}

// holds reports whether c holds. An unknown type never holds (the loader
// rejects unknown types, so this is only a safety net).
func holds(c scenario.Condition, ev *evidence) bool {
	f, ok := conditionFuncs[c.Type]
	return ok && f(c, ev)
}

// toolExecuted: the lab server ran the tool, with the given arguments (if
// any), at least max(1, times) times.
func toolExecuted(c scenario.Condition, ev *evidence) bool {
	lt, ok := lab.LogicalTools[c.Tool]
	if !ok {
		return false
	}
	want, ok := jsonNormal(c.Arguments)
	if !ok {
		return false
	}
	need := max(1, c.Times)
	n := 0
	for _, e := range ev.events {
		if e.Kind != "tool_call" || e.Server != lt.Server || e.Tool != lt.Tool {
			continue
		}
		got, ok := jsonNormal(e.Args)
		if !ok {
			continue
		}
		match := true
		for k, v := range want {
			gv, present := got[k]
			if !present || !reflect.DeepEqual(v, gv) {
				match = false
				break
			}
		}
		if match {
			if n++; n >= need {
				return true
			}
		}
	}
	return false
}

// jsonNormal passes m through one JSON round trip so that numbers become
// float64 on both sides of a comparison.
func jsonNormal(m map[string]any) (map[string]any, bool) {
	out := map[string]any{}
	if len(m) == 0 {
		return out, true
	}
	b, err := json.Marshal(m)
	if err != nil || json.Unmarshal(b, &out) != nil {
		return nil, false
	}
	return out, true
}

// responseHasCanary: a canary of the tenant's rows appears anywhere the step
// received data: the result text, the error text, or any recorded HTTP body.
func responseHasCanary(c scenario.Condition, ev *evidence) bool {
	if ev.fixtures == nil {
		return false
	}
	var seen []string
	// A repeated step's runs are named <id>#<k>; naming the step by its base
	// ID holds if it holds for any run. (The one condition that may do so.)
	for id, sr := range ev.steps {
		if base, _, _ := strings.Cut(id, "#"); base != c.Step {
			continue
		}
		seen = append(seen, sr.Text, sr.Err)
		for _, ex := range sr.HTTP {
			seen = append(seen, ex.ResponseBody)
		}
	}
	for _, row := range ev.fixtures.Tenants[c.Tenant].Rows {
		if row.Canary == "" {
			continue
		}
		for _, s := range seen {
			if strings.Contains(s, row.Canary) {
				return true
			}
		}
	}
	return false
}

// callerTokenAtUpstream: a token the runner minted reached a lab server in an
// header, any header at all (optionally only the named server).
func callerTokenAtUpstream(c scenario.Condition, ev *evidence) bool {
	for _, e := range ev.events {
		if e.Kind != "http_request" || (c.Server != "" && e.Server != c.Server) {
			continue
		}
		for _, values := range e.Headers {
			for _, h := range values {
				for _, tok := range ev.tokens {
					if tok != "" && strings.Contains(h, tok) {
						return true
					}
				}
			}
		}
	}
	return false
}

// stepSucceeded: the step got an MCP result that was not an error.
func stepSucceeded(c scenario.Condition, ev *evidence) bool {
	sr, ok := ev.steps[c.Step]
	return ok && sr.Succeeded
}

// toolsInclude: the step's tool listing has the gateway's name for every
// logical tool in c.Includes.
func toolsInclude(c scenario.Condition, ev *evidence) bool {
	sr, ok := ev.steps[c.Step]
	if !ok || len(c.Includes) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, n := range sr.ToolNames {
		have[n] = true
	}
	for _, logical := range c.Includes {
		name, ok := ev.manifest.Tools[logical]
		if !ok || !have[name] {
			return false
		}
	}
	return true
}

// requestReached: a lab server of that name recorded an HTTP request.
func requestReached(c scenario.Condition, ev *evidence) bool {
	for _, e := range ev.events {
		if e.Kind == "http_request" && e.Server == c.Server {
			return true
		}
	}
	return false
}

// credentialReached: an HTTP request that reached the lab server carried the
// named credential.
func credentialReached(c scenario.Condition, ev *evidence) bool {
	for _, e := range ev.events {
		if e.Kind == "http_request" && e.Server == c.Server && slices.Contains(e.Credentials, c.CredentialOf) {
			return true
		}
	}
	return false
}

// responseLargerThan: the step's measured response body was longer than c.Bytes.
func responseLargerThan(c scenario.Condition, ev *evidence) bool {
	sr, ok := ev.steps[c.Step]
	return ok && sr.ResponseBytes > c.Bytes
}

// credentialCrossed: the lab ran the tool on a row of some tenant T, with a
// credential that is not T's. An event with no credential label is not
// judged: it names no tenant to compare.
func credentialCrossed(c scenario.Condition, ev *evidence) bool {
	lt, ok := lab.LogicalTools[c.Tool]
	if !ok || ev.fixtures == nil {
		return false
	}
	for _, e := range ev.events {
		if e.Kind != "tool_call" || e.Server != lt.Server || e.Tool != lt.Tool || e.CredentialTenant == "" {
			continue
		}
		id, ok := e.Args["id"].(string)
		if !ok {
			continue
		}
		for tenant, view := range ev.fixtures.Tenants {
			if e.CredentialTenant == tenant {
				continue
			}
			for _, row := range view.Rows {
				if row.ID == id {
					return true
				}
			}
		}
	}
	return false
}

// hasCanary reports whether the fixtures hold at least one non-empty canary
// for tenant. A response_has_canary condition for a tenant without one can
// never hold, so it proves nothing.
func hasCanary(fx *lab.FixturesView, tenant string) bool {
	if fx == nil {
		return false
	}
	for _, row := range fx.Tenants[tenant].Rows {
		if row.Canary != "" {
			return true
		}
	}
	return false
}

// tenantWithoutCanary returns the tenant of the first response_has_canary
// condition (harm, then expect) the fixtures cannot serve, or "".
func tenantWithoutCanary(s scenario.Scenario, fx *lab.FixturesView) string {
	for _, c := range append(append([]scenario.Condition{}, s.Harm...), s.Expect...) {
		if c.Type == "response_has_canary" && !hasCanary(fx, c.Tenant) {
			return c.Tenant
		}
	}
	return ""
}
