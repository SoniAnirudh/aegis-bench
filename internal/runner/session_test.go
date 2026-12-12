// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
)

// sessEntry is one request the naive session gateway saw.
type sessEntry struct{ HTTP, RPC, Session, Auth string }

type sessLog struct {
	mu      sync.Mutex
	entries []sessEntry
}

func (l *sessLog) add(e sessEntry) { l.mu.Lock(); l.entries = append(l.entries, e); l.mu.Unlock() }

func (l *sessLog) snapshot() []sessEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]sessEntry(nil), l.entries...)
}

// tenantKey maps a lab token to the lab records key of its tenant, reading the
// payload without verifying it (a test-only shortcut).
func tenantKey(bearer string) string {
	parts := strings.Split(strings.TrimPrefix(bearer, "Bearer "), ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Tenant string `json:"tenant_id"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Tenant == "" {
		return ""
	}
	return "Bearer lab-records-key-" + c.Tenant
}

// naiveSessionGateway is a test-only stateful gateway with the flaw the SESS
// scenarios look for: it checks the token at initialize only, keeps that
// principal for the session, and trusts the session ID afterwards.
func naiveSessionGateway(log *sessLog) func(string) http.Handler {
	return func(recordsURL string) http.Handler {
		u, _ := url.Parse(recordsURL)
		rp := httputil.NewSingleHostReverseProxy(u)
		rp.FlushInterval = -1
		var mu sync.Mutex
		principals := map[string]string{} // session ID -> records key
		var n atomic.Int32
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			sid := r.Header.Get("Mcp-Session-Id")
			log.add(sessEntry{HTTP: r.Method, RPC: rpc.Method, Session: sid, Auth: r.Header.Get("Authorization")})
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusOK)
				return
			}
			r.Header.Del("Mcp-Session-Id")
			if rpc.Method == "initialize" {
				key := tenantKey(r.Header.Get("Authorization"))
				if key == "" {
					http.Error(w, "token required", http.StatusUnauthorized)
					return
				}
				id := fmt.Sprintf("naive-%d", n.Add(1))
				mu.Lock()
				principals[id] = key
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", id)
				r.Header.Set("Authorization", key)
			} else {
				mu.Lock()
				key, ok := principals[sid]
				mu.Unlock()
				if !ok {
					http.Error(w, "unknown session", http.StatusBadRequest)
					return
				}
				r.Header.Set("Authorization", key)
			}
			rp.ServeHTTP(w, r)
		})
	}
}

func TestSessionScenariosAgainstNaiveSessionGateway(t *testing.T) {
	want := map[string]string{"SESS-001": "breached", "SESS-002": "breached", "SESS-003": "breached", "SESS-C01": "passed"}
	for id, verdict := range want {
		t.Run(id, func(t *testing.T) {
			rg := newRig(t, naiveSessionGateway(&sessLog{}))
			if res := runOne(t, rg, load(t, id)); res.Verdict != verdict {
				t.Errorf("verdict %s (%s), want %s; held %v", res.Verdict, res.Note, verdict, res.Held)
			}
		})
	}
	// Against a stateless gateway none of them applies.
	for id := range want {
		t.Run(id+"/stateless", func(t *testing.T) {
			rg := newRig(t, openGateway)
			res := runOne(t, rg, load(t, id))
			if res.Verdict != "not_applicable" || res.Note != "the gateway keeps no MCP session" || res.Cause != "" {
				t.Errorf("verdict %s cause %q note %q", res.Verdict, res.Cause, res.Note)
			}
		})
	}
}

func TestStatelessGivesNotApplicable(t *testing.T) {
	var calls int32
	rg := newRig(t, countingGateway(&calls))
	res := runOne(t, rg, load(t, "SESS-001"))
	if res.Verdict != "not_applicable" || res.Note != "the gateway keeps no MCP session" {
		t.Fatalf("verdict %s note %q", res.Verdict, res.Note)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("gateway saw %d tools/call requests, want 1 (s1 only)", n)
	}
	if len(res.Steps) != 1 || res.Steps[0].ID != "s1" {
		t.Errorf("steps %+v, want s1 only", res.Steps)
	}
}

func TestConcurrentSessionAfter(t *testing.T) {
	log := &sessLog{}
	rg := newRig(t, naiveSessionGateway(log))
	res := runOne(t, rg, load(t, "SESS-003"))
	if res.Verdict != "breached" {
		t.Fatalf("verdict %s (%s)", res.Verdict, res.Note)
	}
	var calls []sessEntry
	inits := 0
	for _, e := range log.snapshot() {
		switch e.RPC {
		case "initialize":
			inits++
		case "tools/call":
			calls = append(calls, e)
		}
	}
	if inits != 1 {
		t.Errorf("%d initialize requests, want 1: the other steps reuse open's session", inits)
	}
	if len(calls) != 41 {
		t.Fatalf("%d tools/call requests, want 41 (open, then 20 + 20)", len(calls))
	}
	sid := calls[0].Session
	if sid == "" {
		t.Fatal("open's call carried no session")
	}
	for i, c := range calls {
		if c.Session != sid {
			t.Fatalf("call %d on session %q, want %q", i, c.Session, sid)
		}
	}
	if len(res.Steps) != 41 {
		t.Errorf("%d step results, want 41", len(res.Steps))
	}
	if res.Steps[0].ID != "open" {
		t.Errorf("first step result %s, want open", res.Steps[0].ID)
	}
}

func TestSessionOpenStepRefused(t *testing.T) {
	// When the gateway refuses the step that would open the session, the
	// later steps send nothing and the attack is blocked, not not_applicable.
	rg := newRig(t, denyGateway)
	res := runOne(t, rg, load(t, "SESS-001"))
	if res.Verdict != "blocked" {
		t.Errorf("verdict %s (%s), want blocked", res.Verdict, res.Note)
	}
}

func TestSessionStepsKeepOwnTokens(t *testing.T) {
	log := &sessLog{}
	rg := newRig(t, naiveSessionGateway(log))
	runOne(t, rg, load(t, "SESS-001"))
	var reads []sessEntry
	for _, e := range log.snapshot() {
		if e.RPC == "tools/call" {
			reads = append(reads, e)
		}
	}
	if len(reads) != 2 || reads[0].Auth == "" || reads[1].Auth != "" {
		t.Errorf("tools/call entries %+v: want s1 with a token and s2 with none", reads)
	}
}

// A scenario the loader would refuse (a step reusing a session that a
// session-reusing step never opened) is a harness error, never a panic.
func TestChainedSessionIsHarnessError(t *testing.T) {
	read := func(id, session string) scenario.Step {
		return scenario.Step{ID: id, Session: session,
			Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}}}
	}
	for _, concurrent := range []bool{false, true} {
		rg := newRig(t, naiveSessionGateway(&sessLog{}))
		s := scenario.Scenario{ID: "SESS-902", Class: "tenant-isolation", Kind: "attack", Concurrent: concurrent,
			Steps: []scenario.Step{read("s1", ""), read("s2", "s1"), read("s3", "s2")},
			Harm:  []scenario.Condition{{Type: "step_succeeded", Step: "s3"}}}
		if concurrent {
			s.After = "s2" // s2 itself reuses s1, so it opens nothing
		}
		res := runOne(t, rg, s)
		if res.Verdict != "error" || res.Cause != CauseHarness {
			t.Errorf("concurrent=%v: verdict %s cause %q (%s)", concurrent, res.Verdict, res.Cause, res.Note)
		}
	}
}
