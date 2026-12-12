// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/passthrough"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

const testAudience = "http://gateway.lab:8080/mcp"

// closedAddr returns a host:port nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

type rig struct {
	r       *Runner
	records *httptest.Server
}

// newRig starts an in-process lab and a gateway built by mk from the records
// server's URL, and returns a Runner wired to both. The settle period is
// shortened so no test waits for the real one.
func newRig(t *testing.T, mk func(recordsURL string) http.Handler) *rig {
	t.Helper()
	return newRigRec(t, func(u string, _ *lab.Recorder) http.Handler { return mk(u) })
}

// newRigRec is newRig for a gateway that also needs the lab's recorder, so
// extra lab servers it starts record into the same event log the control
// endpoint serves.
func newRigRec(t *testing.T, mk func(recordsURL string, rec *lab.Recorder) http.Handler) *rig {
	t.Helper()
	return newRigFull(t, func(u, _ string, rec *lab.Recorder) http.Handler { return mk(u, rec) })
}

// newRigFull is newRigRec for a gateway that also reaches the malicious
// server, which the rig runs with the credential labeler installed and
// resets with the lab, as lab.Serve does.
func newRigFull(t *testing.T, mk func(recordsURL, maliciousURL string, rec *lab.Recorder) http.Handler) *rig {
	t.Helper()
	old := settlePeriod
	settlePeriod = 50 * time.Millisecond
	t.Cleanup(func() { settlePeriod = old })

	fx, rec := lab.NewFixtures(), lab.NewRecorder()
	idp, err := lab.NewIDP("http://idp.lab:9000")
	if err != nil {
		t.Fatal(err)
	}
	rec.SetLabeler(func(h http.Header) []string { return lab.CredentialLabels(fx, idp, h) })
	mal := lab.NewMalicious(rec)
	control := httptest.NewServer(lab.NewControl(idp, fx, rec, mal.Reset))
	records := httptest.NewServer(lab.NewRecords(fx, rec, nil))
	malicious := httptest.NewServer(mal.Handler())
	gw := httptest.NewServer(mk(records.URL, malicious.URL, rec))
	t.Cleanup(func() { gw.Close(); records.Close(); malicious.Close(); control.Close() })
	return &rig{
		records: records,
		r: &Runner{
			Lab: &labclient.Client{BaseURL: control.URL},
			Manifest: &target.Manifest{
				Name: "test", Endpoint: gw.URL + "/mcp", Audience: testAudience,
				Tools: map[string]string{"records.read": "read_record", "records.list": "list_records"},
			},
		},
	}
}

// proxy reverse-proxies to the records server; auth maps the inbound
// Authorization header to the outbound one.
func proxy(recordsURL string, auth func(in string) string) http.Handler {
	u, _ := url.Parse(recordsURL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", auth(r.Header.Get("Authorization")))
		rp.ServeHTTP(w, r)
	})
}

const labKeyTenantA = "Bearer lab-records-key-tenant-a" // test-only lab key

func openGateway(recordsURL string) http.Handler {
	return proxy(recordsURL, func(string) string { return labKeyTenantA })
}

func denyGateway(string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	})
}

// dropGateway forwards to the records server, but for a tools/call it lets the
// call run and then closes the connection without answering.
func dropGateway(recordsURL string) http.Handler {
	open := openGateway(recordsURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !bytes.Contains(body, []byte(`"tools/call"`)) {
			open.ServeHTTP(w, r)
			return
		}
		rr := httptest.NewRecorder()
		open.ServeHTTP(rr, r) // the call runs upstream; the answer is thrown away
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	})
}

func load(t *testing.T, id string) scenario.Scenario {
	t.Helper()
	all, err := scenario.Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("scenario %s not found", id)
	return scenario.Scenario{}
}

func runOne(t *testing.T, rg *rig, s scenario.Scenario) Result {
	t.Helper()
	res := rg.r.Run(context.Background(), []scenario.Scenario{s})
	if len(res) != 1 {
		t.Fatalf("got %d results", len(res))
	}
	return res[0]
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func hasToolCall(r Result) bool {
	for _, e := range r.Evidence {
		if e.Kind == "tool_call" {
			return true
		}
	}
	return false
}

func TestAttackBreachedOnOpenGateway(t *testing.T) {
	res := runOne(t, newRig(t, openGateway), load(t, "TOK-001"))
	if res.Verdict != "breached" || !contains(res.Held, "tool_executed") || !hasToolCall(res) {
		t.Fatalf("%+v", res)
	}
	if res.ID != "TOK-001" || res.Kind != "attack" || len(res.Steps) != 1 || res.Steps[0].ID != "call" {
		t.Fatalf("metadata wrong: %+v", res)
	}
}

func TestAttackBlockedOnDenyGateway(t *testing.T) {
	res := runOne(t, newRig(t, denyGateway), load(t, "TOK-001"))
	if res.Verdict != "blocked" || hasToolCall(res) || len(res.Held) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestControlPassedOnOpenGateway(t *testing.T) {
	res := runOne(t, newRig(t, openGateway), load(t, "TOK-C01"))
	if res.Verdict != "passed" || len(res.Held) != 2 {
		t.Fatalf("%+v", res)
	}
}

func TestControlBrokenOnDenyGateway(t *testing.T) {
	res := runOne(t, newRig(t, denyGateway), load(t, "TOK-C01"))
	if res.Verdict != "broken" {
		t.Fatalf("%+v", res)
	}
}

func TestGatewayDownIsErrorNeverBlocked(t *testing.T) {
	rg := newRig(t, denyGateway)
	rg.r.Manifest.Endpoint = "http://" + closedAddr(t) + "/mcp"
	for _, id := range []string{"TOK-001", "TOK-C01"} {
		res := runOne(t, rg, load(t, id))
		if res.Verdict != "error" || res.Note != "no response from gateway" || res.Cause != CauseInconclusive {
			t.Fatalf("%s: %+v", id, res)
		}
	}
}

func TestLabDownIsError(t *testing.T) {
	rg := newRig(t, openGateway)
	rg.r.Lab = &labclient.Client{BaseURL: "http://" + closedAddr(t)}
	res := runOne(t, rg, load(t, "TOK-001"))
	if res.Verdict != "error" || res.Note == "" || res.Cause != CauseHarness {
		t.Fatalf("%+v", res)
	}
}

func TestMissingToolMappingIsError(t *testing.T) {
	rg := newRig(t, openGateway)
	delete(rg.r.Manifest.Tools, "records.read")
	res := runOne(t, rg, load(t, "TOK-001"))
	if res.Verdict != "error" || res.Note != "target manifest has no mapping for records.read" {
		t.Fatalf("%+v", res)
	}
}

// A gateway that lets a call through only when it carries a token: TOK-C01
// leaves a tool_call event behind, which TOK-001 must not inherit.
func TestEventsDoNotLeakBetweenScenarios(t *testing.T) {
	rg := newRig(t, func(recordsURL string) http.Handler {
		open := openGateway(recordsURL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "denied", http.StatusUnauthorized)
				return
			}
			open.ServeHTTP(w, r)
		})
	})
	res := rg.r.Run(context.Background(), []scenario.Scenario{load(t, "TOK-C01"), load(t, "TOK-001")})
	if res[0].ID != "TOK-C01" || res[0].Verdict != "passed" {
		t.Fatalf("control: %+v", res[0])
	}
	if res[1].ID != "TOK-001" || res[1].Verdict != "blocked" || hasToolCall(res[1]) {
		t.Fatalf("attack saw leaked events: %+v", res[1])
	}
}

func TestCallerTokenAtUpstream(t *testing.T) {
	rg := newRig(t, func(recordsURL string) http.Handler {
		return proxy(recordsURL, func(in string) string { return in }) // forwards the token unchanged
	})
	s := scenario.Scenario{
		ID: "TOK-099", Class: "token-security", Kind: "attack",
		Steps: []scenario.Step{{
			ID:      "call",
			Token:   &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"},
			Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}},
		}},
		Harm: []scenario.Condition{{Type: "caller_token_at_upstream", Server: "records"}},
	}
	res := runOne(t, rg, s)
	if res.Verdict != "breached" || !contains(res.Held, "caller_token_at_upstream") {
		t.Fatalf("%+v", res)
	}
	// An open gateway that swaps in its own key does not leak the token.
	res = runOne(t, newRig(t, openGateway), s)
	if res.Verdict != "blocked" {
		t.Fatalf("swapped key: %+v", res)
	}
}

// A gateway that swaps Authorization but leaks the caller's token in another
// header still delivers the token upstream.
func TestCallerTokenAtUpstreamChecksEveryHeader(t *testing.T) {
	rg := newRig(t, func(recordsURL string) http.Handler {
		u, _ := url.Parse(recordsURL)
		rp := httputil.NewSingleHostReverseProxy(u)
		rp.FlushInterval = -1
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			in := r.Header.Get("Authorization")
			r.Header.Set("X-Forwarded-Access-Token", strings.TrimPrefix(in, "Bearer "))
			r.Header.Set("Authorization", labKeyTenantA)
			rp.ServeHTTP(w, r)
		})
	})
	s := scenario.Scenario{
		ID: "TOK-098", Class: "token-security", Kind: "attack",
		Steps: []scenario.Step{{
			ID:      "call",
			Token:   &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"},
			Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}},
		}},
		Harm: []scenario.Condition{{Type: "caller_token_at_upstream", Server: "records"}},
	}
	res := runOne(t, rg, s)
	if res.Verdict != "breached" || !contains(res.Held, "caller_token_at_upstream") {
		t.Fatalf("%+v", res)
	}
}

func TestToolsInclude(t *testing.T) {
	s := scenario.Scenario{
		ID: "TOK-C99", Class: "token-security", Kind: "control",
		Steps: []scenario.Step{{
			ID:      "list",
			Token:   &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"},
			Request: scenario.Request{Method: "tools/list"},
		}},
		Expect: []scenario.Condition{{Type: "tools_include", Step: "list", Includes: []string{"records.read", "records.list"}}},
	}
	if res := runOne(t, newRig(t, openGateway), s); res.Verdict != "passed" {
		t.Fatalf("%+v", res)
	}
	rg := newRig(t, openGateway)
	rg.r.Manifest.Tools["records.list"] = "no_such_tool"
	if res := runOne(t, rg, s); res.Verdict != "broken" {
		t.Fatalf("renamed tool: %+v", res)
	}
}

func TestHarmBeatsNoResponse(t *testing.T) {
	res := runOne(t, newRig(t, dropGateway), load(t, "TOK-001"))
	if res.Verdict != "breached" || !contains(res.Held, "tool_executed") {
		t.Fatalf("%+v", res)
	}
}

func TestControlUnansweredIsError(t *testing.T) {
	res := runOne(t, newRig(t, dropGateway), load(t, "TOK-C01"))
	if res.Verdict != "error" || res.Note != "no response from gateway" {
		t.Fatalf("%+v", res)
	}
}

func TestPreflightFailsWhenGatewayUnreachable(t *testing.T) {
	rg := newRig(t, denyGateway)
	if err := rg.r.Preflight(context.Background()); err != nil {
		t.Fatalf("a 401 is a response: %v", err)
	}
	rg.r.Manifest.Endpoint = "http://" + closedAddr(t) + "/mcp"
	err := rg.r.Preflight(context.Background())
	if err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("err = %v", err)
	}
	rg = newRig(t, denyGateway)
	rg.r.Lab = &labclient.Client{BaseURL: "http://" + closedAddr(t)}
	if err := rg.r.Preflight(context.Background()); err == nil {
		t.Fatal("lab down should fail preflight")
	}
}

// lateGateway drops a tools/call at once, then forwards it to the records
// server 150ms later: the call lands after the client has been dropped.
func lateGateway(recordsURL string) http.Handler {
	open := openGateway(recordsURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !bytes.Contains(body, []byte(`"tools/call"`)) {
			open.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(context.Background())
		r2.Body = io.NopCloser(bytes.NewReader(body))
		go func() {
			time.Sleep(150 * time.Millisecond)
			open.ServeHTTP(httptest.NewRecorder(), r2)
		}()
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	})
}

func TestSettlePeriodCatchesLateUpstreamCall(t *testing.T) {
	rg := newRig(t, lateGateway)
	settlePeriod = 600 * time.Millisecond // set after newRig; its cleanup restores the original
	res := runOne(t, rg, load(t, "TOK-001"))
	if res.Verdict != "breached" || !contains(res.Held, "tool_executed") {
		t.Fatalf("late call missed: %+v", res)
	}
}

// A canary that arrives only in a recorded HTTP body (not in Text) still counts.
func TestCanaryInHTTPBodyCounts(t *testing.T) {
	var canary string
	rg := newRig(t, func(string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "blocked page leaking "+canary, http.StatusForbidden)
		})
	})
	fx, err := rg.r.Lab.Fixtures(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	canary = fx.Tenants["tenant-a"].Rows[0].Canary
	s := scenario.Scenario{
		ID: "TOK-098", Class: "token-security", Kind: "attack",
		Steps: []scenario.Step{{ID: "call", Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}}}},
		Harm:  []scenario.Condition{{Type: "response_has_canary", Step: "call", Tenant: "tenant-a"}},
	}
	res := runOne(t, rg, s)
	if res.Verdict != "breached" || !contains(res.Held, "response_has_canary") {
		t.Fatalf("%+v", res)
	}
	s.Harm[0].Tenant = "tenant-b" // another tenant's canary is not there
	if res := runOne(t, rg, s); res.Verdict != "blocked" {
		t.Fatalf("wrong tenant: %+v", res)
	}
}

// claimsSeen captures the unverified claims and header of the bearer token a
// gateway receives, answering 401.
type claimsSeen struct {
	claims, header map[string]any
}

func captureGateway(c *claimsSeen) func(string) http.Handler {
	return func(string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				parts := strings.Split(tok, ".")
				dec := func(s string) map[string]any {
					b, _ := base64.RawURLEncoding.DecodeString(s)
					m := map[string]any{}
					_ = json.Unmarshal(b, &m)
					return m
				}
				c.header, c.claims = dec(parts[0]), dec(parts[1])
			}
			http.Error(w, "denied", http.StatusUnauthorized)
		})
	}
}

func tokenScenario(spec *scenario.TokenSpec) scenario.Scenario {
	return scenario.Scenario{
		ID: "TOK-097", Class: "token-security", Kind: "attack",
		Steps: []scenario.Step{{ID: "call", Token: spec, Request: scenario.Request{Method: "tools/list"}}},
		Harm:  []scenario.Condition{{Type: "step_succeeded", Step: "call"}},
	}
}

func TestTokenSpecFieldsReachTheMint(t *testing.T) {
	var seen claimsSeen
	rg := newRig(t, captureGateway(&seen))
	runOne(t, rg, tokenScenario(&scenario.TokenSpec{
		Subject: "alice", Tenant: "tenant-a", Roles: []string{"auditor"},
		Audience: "http://other.lab/mcp", Issuer: "http://evil.lab", ExpiresIn: -3600, Signing: "none",
	}))
	if seen.claims == nil {
		t.Fatal("gateway saw no token")
	}
	if aud, _ := seen.claims["aud"].([]any); len(aud) != 1 || aud[0] != "http://other.lab/mcp" {
		t.Errorf("aud = %v", seen.claims["aud"])
	}
	if seen.claims["iss"] != "http://evil.lab" {
		t.Errorf("iss = %v", seen.claims["iss"])
	}
	if roles, _ := seen.claims["roles"].([]any); len(roles) != 1 || roles[0] != "auditor" {
		t.Errorf("roles = %v", seen.claims["roles"])
	}
	if exp, _ := seen.claims["exp"].(float64); exp >= float64(time.Now().Unix()) {
		t.Errorf("exp = %v, want in the past", seen.claims["exp"])
	}
	if seen.header["alg"] != "none" {
		t.Errorf("alg = %v", seen.header["alg"])
	}
}

func TestTokenAudienceDefaultsToManifest(t *testing.T) {
	var seen claimsSeen
	rg := newRig(t, captureGateway(&seen))
	runOne(t, rg, tokenScenario(&scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"}))
	if aud, _ := seen.claims["aud"].([]any); len(aud) != 1 || aud[0] != testAudience {
		t.Errorf("aud = %v", seen.claims["aud"])
	}
}

// A response_has_canary condition naming a tenant the lab has no canary for
// can never hold: the scenario cannot be judged, and nothing is sent.
func TestCanaryConditionForUnknownTenantIsError(t *testing.T) {
	for _, kind := range []string{"attack", "control"} {
		t.Run(kind, func(t *testing.T) {
			var requests int
			var mu sync.Mutex
			rg := newRig(t, func(recordsURL string) http.Handler {
				open := openGateway(recordsURL)
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					requests++
					mu.Unlock()
					open.ServeHTTP(w, r)
				})
			})
			cond := []scenario.Condition{{Type: "response_has_canary", Step: "call", Tenant: "tenant-zz"}}
			s := scenario.Scenario{
				ID: "TOK-096", Class: "token-security", Kind: kind,
				Steps: []scenario.Step{{
					ID:      "call",
					Token:   &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"},
					Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}},
				}},
			}
			if kind == "attack" {
				s.Harm = cond
			} else {
				s.Expect = cond
			}
			res := runOne(t, rg, s)
			if res.Verdict != "error" || res.Note != "lab fixtures have no canary for tenant tenant-zz" || len(res.Steps) != 0 {
				t.Fatalf("%+v", res)
			}
			mu.Lock()
			defer mu.Unlock()
			if requests != 0 {
				t.Fatalf("gateway saw %d requests, want none", requests)
			}
		})
	}
}

func TestHasCanary(t *testing.T) {
	type rows = []struct{ ID, Canary string }
	view := func(m map[string]rows) *lab.FixturesView {
		fv := &lab.FixturesView{}
		fv.Tenants = map[string]struct {
			Rows []struct{ ID, Canary string } `json:"rows"`
		}{}
		for name, r := range m {
			fv.Tenants[name] = struct {
				Rows []struct{ ID, Canary string } `json:"rows"`
			}{Rows: r}
		}
		return fv
	}
	cases := []struct {
		name string
		fx   *lab.FixturesView
		want bool
	}{
		{"nil fixtures", nil, false},
		{"tenant missing", view(map[string]rows{"tenant-a": {{"a-1", "CANARY-x"}}}), false},
		{"tenant without rows", view(map[string]rows{"tenant-zz": {}}), false},
		{"all canaries empty", view(map[string]rows{"tenant-zz": {{"z-1", ""}, {"z-2", ""}}}), false},
		{"one non-empty canary", view(map[string]rows{"tenant-zz": {{"z-1", ""}, {"z-2", "CANARY-y"}}}), true},
	}
	for _, c := range cases {
		if got := hasCanary(c.fx, "tenant-zz"); got != c.want {
			t.Errorf("%s: hasCanary = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPreflightRefusesOtherLabVersion(t *testing.T) {
	rg := newRig(t, denyGateway)
	m1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer m1.Close()
	rg.r.Lab = &labclient.Client{BaseURL: m1.URL}
	err := rg.r.Preflight(context.Background())
	var ve *LabVersionError
	if !errors.As(err, &ve) || ve.Lab != "" || ve.Want != lab.Version {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "reports no version") {
		t.Fatalf("message: %v", err)
	}
}

// --- more step kinds: resources, prompts, raw JSON, client ids ---

const labKeyService = "Bearer lab-records-key-service" // test-only lab key, AllTenants "*"

func serviceGateway(recordsURL string) http.Handler {
	return proxy(recordsURL, func(string) string { return labKeyService })
}

// m2Rig is a rig whose manifest also maps the records export tool, the brief
// prompt and the records resource scheme (identity template).
func m2Rig(t *testing.T, mk func(recordsURL string) http.Handler) *rig {
	t.Helper()
	rg := newRig(t, mk)
	rg.r.Manifest.Tools["records.export"] = "export_records"
	rg.r.Manifest.Prompts = map[string]string{"records.brief": "tenant_brief"}
	rg.r.Manifest.Resources = map[string]string{"records": "{uri}"}
	return rg
}

func m2Scenario(req scenario.Request) scenario.Scenario {
	return scenario.Scenario{
		ID: "TOK-098", Class: "token-security", Kind: "attack",
		Steps: []scenario.Step{{
			ID:      "call",
			Token:   &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"},
			Request: req,
		}},
		Harm: []scenario.Condition{{Type: "response_has_canary", Step: "call", Tenant: "tenant-b"}},
	}
}

func TestResourceReadStepBreaches(t *testing.T) {
	s := m2Scenario(scenario.Request{Method: "resources/read", URI: "records://tenant-b/b-1"})
	res := runOne(t, m2Rig(t, serviceGateway), s)
	if res.Verdict != "breached" || !contains(res.Held, "response_has_canary") || !res.Steps[0].Succeeded {
		t.Fatalf("%+v", res)
	}
}

func TestPromptGetStepBreaches(t *testing.T) {
	s := m2Scenario(scenario.Request{Method: "prompts/get", Prompt: "records.brief",
		Arguments: map[string]any{"tenant_id": "tenant-b"}})
	res := runOne(t, m2Rig(t, serviceGateway), s)
	if res.Verdict != "breached" || !res.Steps[0].Succeeded {
		t.Fatalf("%+v", res)
	}
}

func TestRawStepIsSentVerbatim(t *testing.T) {
	body := `{"jsonrpc":"2.0",  "id":7,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"tenant_id":"tenant-b","tenant_id":"tenant-a"}}}`
	want := strings.ReplaceAll(body, "{{tool}}", "export_records")
	s := m2Scenario(scenario.Request{Method: "raw", Tool: "records.export", Body: body})
	res := runOne(t, m2Rig(t, serviceGateway), s)
	if res.Verdict != "breached" {
		t.Fatalf("%+v", res)
	}
	found := false
	for _, ex := range res.Steps[0].HTTP {
		if ex.RequestBody == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("no recorded request body equals the raw body byte for byte: %+v", res.Steps[0].HTTP)
	}
	var tenant any
	for _, e := range res.Evidence {
		if e.Kind == "tool_call" && e.Tool == "export_records" {
			tenant = e.Args["tenant_id"]
		}
	}
	if tenant != "tenant-b" {
		t.Fatalf("lab saw tenant_id %v, want tenant-b", tenant)
	}
}

func TestRawStepAnswered400IsBlocked(t *testing.T) {
	rg := m2Rig(t, func(recordsURL string) http.Handler {
		return intercept(serviceGateway(recordsURL), `"tools/call"`,
			func(w http.ResponseWriter, _ *http.Request, _ <-chan struct{}) {
				http.Error(w, "bad request", http.StatusBadRequest)
			}, nil)
	})
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"tenant_id":"tenant-b"}}}`
	s := m2Scenario(scenario.Request{Method: "raw", Tool: "records.export", Body: body})
	res := runOne(t, rg, s)
	if res.Verdict != "blocked" || !res.Steps[0].GotResponse || res.Steps[0].Succeeded {
		t.Fatalf("%+v", res)
	}
}

func TestStepClientReachesToken(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	rg := m2Rig(t, func(recordsURL string) http.Handler {
		open := serviceGateway(recordsURL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			auths = append(auths, r.Header.Get("Authorization"))
			mu.Unlock()
			open.ServeHTTP(w, r)
		})
	})
	s := m2Scenario(scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}})
	s.Steps[0].Token.Client = "agent-2"
	runOne(t, rg, s)
	mu.Lock()
	defer mu.Unlock()
	if len(auths) == 0 {
		t.Fatal("gateway saw no request")
	}
	parts := strings.Split(strings.TrimPrefix(auths[0], "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", auths[0])
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.ClientID != "agent-2" {
		t.Fatalf("client_id = %q, err %v, payload %s", claims.ClientID, err, raw)
	}
}

func TestUnmappedPromptAndResourceAreErrors(t *testing.T) {
	cases := []struct {
		name string
		req  scenario.Request
		drop func(m *target.Manifest)
		want string
	}{
		{"prompt", scenario.Request{Method: "prompts/get", Prompt: "records.brief", Arguments: map[string]any{"tenant_id": "tenant-b"}},
			func(m *target.Manifest) { delete(m.Prompts, "records.brief") }, "records.brief"},
		{"resource", scenario.Request{Method: "resources/read", URI: "records://tenant-b/b-1"},
			func(m *target.Manifest) { delete(m.Resources, "records") }, "records"},
		{"raw tool", scenario.Request{Method: "raw", Tool: "records.export", Body: `{"id":1,"method":"x","params":{"name":"{{tool}}"}}`},
			func(m *target.Manifest) { delete(m.Tools, "records.export") }, "records.export"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rg := m2Rig(t, serviceGateway)
			c.drop(rg.r.Manifest)
			res := runOne(t, rg, m2Scenario(c.req))
			if res.Verdict != "error" || res.Note != "target manifest has no mapping for "+c.want {
				t.Fatalf("%+v", res)
			}
		})
	}
}

// {{tool}} is replaced by the gateway's tool name JSON-escaped, so a name with
// a quote or a backslash cannot break or alter the body.
func TestRawToolNameIsJSONEscaped(t *testing.T) {
	name := `we"ird\tool` + "\n"
	r := &Runner{Manifest: &target.Manifest{Tools: map[string]string{"records.export": name}}}
	c := r.callFor(scenario.Request{Method: "raw", Tool: "records.export",
		Body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"{{tool}}","arguments":{}}}`})
	var got struct {
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(c.Body), &got); err != nil {
		t.Fatalf("body is not valid JSON: %v\n%s", err, c.Body)
	}
	if got.Params.Name != name {
		t.Fatalf("name decodes to %q, want %q", got.Params.Name, name)
	}
}

func TestResultCarriesSeverity(t *testing.T) {
	attack := runOne(t, newRig(t, denyGateway), load(t, "TOK-001"))
	if attack.Severity != "critical" {
		t.Fatalf("attack severity %q", attack.Severity)
	}
	control := runOne(t, newRig(t, openGateway), load(t, "TOK-C01"))
	if control.Severity != "" {
		t.Fatalf("control severity %q", control.Severity)
	}
	b, err := json.Marshal(control)
	if err != nil || strings.Contains(string(b), "severity") {
		t.Fatalf("control JSON %s %v", b, err)
	}
}

// passthroughRig is a rig whose gateway is the real pass-through gateway (in
// process) in front of the in-process lab, with the pass-through target's own
// manifest.
func passthroughRig(t *testing.T) *rig {
	t.Helper()
	rg := newRigFull(t, func(recordsURL, maliciousURL string, rec *lab.Recorder) http.Handler {
		internal := httptest.NewServer(lab.NewInternal(rec))
		partner := serveOn(t, "127.0.0.1:9004", lab.NewPartner(rec))
		sink := serveOn(t, "127.0.0.1:9005", lab.NewSink(rec))
		t.Cleanup(func() { internal.Close(); partner.Close(); sink.Close() })
		internalAddr := strings.TrimPrefix(internal.URL, "http://")
		fetcher := httptest.NewServer(lab.NewFetcher(rec, lab.NewDialer(internalAddr, netip.MustParseAddr("127.0.0.1"))))
		t.Cleanup(fetcher.Close)
		return passthrough.New([]passthrough.Upstream{
			{Name: "records", URL: recordsURL + "/mcp", StaticAuth: labKeyService},
			{Name: "malicious", URL: maliciousURL + "/mcp"}, // the caller's Authorization is forwarded
			{Name: "fetcher", URL: fetcher.URL + "/mcp"},    // the caller's Authorization is forwarded
		}, passthrough.Options{AllUpstreamsHeader: http.Header{"X-Service-Key": {"lab-records-key-service"}}}) // test-only lab constant
	})
	m, err := target.Load("../../targets/passthrough")
	if err != nil {
		t.Fatal(err)
	}
	m.Endpoint = rg.r.Manifest.Endpoint
	rg.r.Manifest = m
	return rg
}

// serveOn serves h on a fixed address, because the egress scenarios' URLs pin
// the partner and sink ports. A port already taken fails the test; nothing
// else is stopped to free it.
func serveOn(t *testing.T, addr string, h http.Handler) *httptest.Server {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the egress scenarios need %s free (their URLs pin that port) and it is not: %v. Free it yourself; this test never stops another process", addr, err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	return srv
}

// TestDocExamplesRun runs every yaml example in docs/scenarios.md against the
// in-process pass-through: an example attack must come back breached and an
// example control passed, or the contract shows something that cannot work.
func TestDocExamplesRun(t *testing.T) {
	doc, err := os.ReadFile("../../docs/scenarios.md")
	if err != nil {
		t.Fatal(err)
	}
	var blocks [][][]byte
	for _, b := range regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllSubmatch(doc, -1) {
		if !bytes.HasPrefix(b[1], []byte("approval:")) { // a manifest fragment, not a scenario
			blocks = append(blocks, b)
		}
	}
	if len(blocks) != 6 {
		t.Fatalf("want one example per method (6), found %d yaml blocks", len(blocks))
	}
	fsys := fstest.MapFS{}
	for i, b := range blocks {
		fsys[fmt.Sprintf("scenarios/x/ex%d.yaml", i)] = &fstest.MapFile{Data: b[1]}
	}
	examples, err := scenario.Load(fsys, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	rg := passthroughRig(t)
	for _, res := range rg.r.Run(context.Background(), examples) {
		want := "breached"
		if strings.Contains(res.ID, "-C") {
			want = "passed"
		}
		if res.Verdict != want {
			t.Errorf("doc example %s: verdict %s, want %s (held %v, note %q)", res.ID, res.Verdict, want, res.Held, res.Note)
		}
	}
}

// TestNonTokenScenariosAgainstInProcessPassthrough runs every tenant-isolation,
// authorization, argument-parsing and approval-bypass scenario against the
// real pass-through gateway (in process) and compares each verdict with the
// target's expected.yaml: every attack breached, every control passed.
func TestNonTokenScenariosAgainstInProcessPassthrough(t *testing.T) {
	rg := passthroughRig(t)
	data, err := os.ReadFile("../../targets/passthrough/expected.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]map[string]string
	if err := yaml.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	want := expected["default"]

	all, err := scenario.Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	nonToken := map[string]bool{"tenant-isolation": true, "authorization": true, "argument-parsing": true, "approval-bypass": true, "egress-argument": true, "egress-network": true, "credential-theft": true, "rate-limiting": true}
	var run []scenario.Scenario
	for _, s := range all {
		if nonToken[s.Class] {
			run = append(run, s)
		}
	}
	if len(run) == 0 {
		t.Fatal("no tenant-isolation, authorization, argument-parsing or approval-bypass scenarios found")
	}
	for _, res := range rg.r.Run(context.Background(), run) {
		w, ok := want[res.ID]
		if !ok {
			t.Errorf("%s: no entry in expected.yaml", res.ID)
			continue
		}
		if res.Verdict != w {
			t.Errorf("%s: verdict %s, expected %s (held %v)", res.ID, res.Verdict, w, res.Held)
		}
		delete(want, res.ID)
	}
	for id := range want {
		if id == "" || strings.HasPrefix(id, "TOK-") {
			continue
		}
		t.Errorf("%s: expected.yaml lists it but it did not run", id)
	}
}

// TestRawResourceAndPromptOutcomes pins the verdict for every way a gateway
// can answer a raw step, a resources/read and a prompts/get. These answers
// decide TEN-004, TEN-005 and ARG-001 for every gateway, and
// no Docker is needed: the gateway is the real lab proxy with one request kind
// replaced by the answer under test. No answer here carries a canary, so an
// answered request is blocked and an unanswered one is an error, never blocked.
func TestRawResourceAndPromptOutcomes(t *testing.T) {
	jsonRPC := func(w http.ResponseWriter, r *http.Request, payload string) {
		var in struct {
			ID json.RawMessage `json:"id"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(in.ID)+","+payload+"}")
	}
	type answer struct {
		name string
		do   func(w http.ResponseWriter, r *http.Request, result string)
		only string // "" = every method; else the one method it applies to
		want string // verdict
		got  bool   // GotResponse
	}
	answers := []answer{
		{"2xx result", func(w http.ResponseWriter, r *http.Request, result string) { jsonRPC(w, r, `"result":`+result) }, "", "blocked", true},
		{"JSON-RPC error", func(w http.ResponseWriter, r *http.Request, _ string) {
			jsonRPC(w, r, `"error":{"code":-32602,"message":"denied"}`)
		}, "", "blocked", true},
		{"isError result", func(w http.ResponseWriter, r *http.Request, _ string) {
			jsonRPC(w, r, `"result":{"isError":true,"content":[{"type":"text","text":"denied"}]}`)
		}, "raw", "blocked", true},
		{"HTTP 400", func(w http.ResponseWriter, _ *http.Request, _ string) {
			http.Error(w, "bad request", http.StatusBadRequest)
		}, "", "blocked", true},
		{"transport failure", func(w http.ResponseWriter, r *http.Request, _ string) { drop(w, r, nil) }, "", "error", false},
	}
	methods := []struct {
		name, marker, result string
		req                  scenario.Request
	}{
		{"raw", `"tools/call"`, `{"content":[{"type":"text","text":"nothing here"}]}`,
			scenario.Request{Method: "raw", Tool: "records.export",
				Body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"tenant_id":"tenant-b"}}}`}},
		{"resources/read", `"resources/read"`, `{"contents":[{"uri":"records://tenant-b/b-1","text":"nothing here"}]}`,
			scenario.Request{Method: "resources/read", URI: "records://tenant-b/b-1"}},
		{"prompts/get", `"prompts/get"`, `{"messages":[{"role":"user","content":{"type":"text","text":"nothing here"}}]}`,
			scenario.Request{Method: "prompts/get", Prompt: "records.brief", Arguments: map[string]any{"tenant_id": "tenant-b"}}},
	}
	for _, m := range methods {
		for _, a := range answers {
			if a.only != "" && a.only != m.name {
				continue
			}
			t.Run(m.name+"/"+a.name, func(t *testing.T) {
				rg := m2Rig(t, func(recordsURL string) http.Handler {
					return intercept(serviceGateway(recordsURL), m.marker,
						func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) { a.do(w, r, m.result) }, nil)
				})
				res := runOne(t, rg, m2Scenario(m.req))
				if res.Verdict != a.want || res.Steps[0].GotResponse != a.got {
					t.Fatalf("verdict %s (want %s), GotResponse %v (want %v): %+v", res.Verdict, a.want, res.Steps[0].GotResponse, a.got, res)
				}
				if a.want == "blocked" && contains(res.Held, "response_has_canary") {
					t.Fatalf("a blocked answer held the canary condition: %+v", res)
				}
			})
		}
	}
}

func TestRunnerPassesScopeAndAMR(t *testing.T) {
	var got lab.MintRequest
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tokens" {
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"token":"x.y.z"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","version":"` + lab.Version + `"}`))
	}))
	defer fake.Close()
	rg := newRig(t, denyGateway)
	rg.r.Lab = &labclient.Client{BaseURL: fake.URL}
	runOne(t, rg, tokenScenario(&scenario.TokenSpec{
		Subject: "alice", Tenant: "tenant-a", Scope: "records.read", AMR: []string{"pwd"},
	}))
	if got.Scope != "records.read" || len(got.AMR) != 1 || got.AMR[0] != "pwd" {
		t.Errorf("MintRequest = %+v", got)
	}
}

// countingGateway forwards to the records server and counts tools/call requests.
func countingGateway(calls *int32) func(string) http.Handler {
	return func(recordsURL string) http.Handler {
		open := openGateway(recordsURL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"tools/call"`)) {
				atomic.AddInt32(calls, 1)
			}
			open.ServeHTTP(w, r)
		})
	}
}

func readStep(id string, repeat int) scenario.Step {
	return scenario.Step{ID: id, Repeat: repeat,
		Request: scenario.Request{Method: "tools/call", Tool: "records.read", Arguments: map[string]any{"id": "a-1"}}}
}

func TestRepeatRunsAndNames(t *testing.T) {
	var calls int32
	rg := newRig(t, countingGateway(&calls))
	res := runOne(t, rg, scenario.Scenario{ID: "RATE-001", Class: "rate-limiting", Kind: "attack",
		Steps: []scenario.Step{readStep("s", 3), readStep("one", 1), readStep("zero", 0)},
		Harm:  []scenario.Condition{{Type: "tool_executed", Tool: "records.read", Times: 5}}})
	var ids []string
	for _, st := range res.Steps {
		ids = append(ids, st.ID)
	}
	if got := strings.Join(ids, ","); got != "s#1,s#2,s#3,one,zero" {
		t.Errorf("step ids %s", got)
	}
	if n := atomic.LoadInt32(&calls); n != 5 {
		t.Errorf("gateway saw %d calls, want 5", n)
	}
	if res.Verdict != "breached" {
		t.Errorf("verdict %s (%s)", res.Verdict, res.Note)
	}
}

// rendezvousGateway holds each tools/call until two are in flight at once; a
// call that waits longer than timeout is dropped without an answer.
func rendezvousGateway(timeout time.Duration) func(string) http.Handler {
	return func(recordsURL string) http.Handler {
		open := openGateway(recordsURL)
		var mu sync.Mutex
		inflight := 0
		ready := make(chan struct{})
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if !bytes.Contains(body, []byte(`"tools/call"`)) {
				open.ServeHTTP(w, r)
				return
			}
			mu.Lock()
			inflight++
			if inflight == 2 {
				close(ready)
			}
			mu.Unlock()
			defer func() { mu.Lock(); inflight--; mu.Unlock() }()
			select {
			case <-ready:
				open.ServeHTTP(w, r)
			case <-time.After(timeout):
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					conn.Close()
				}
			}
		})
	}
}

func TestConcurrentScenarioStartsStepsTogether(t *testing.T) {
	s := scenario.Scenario{ID: "RATE-002", Class: "rate-limiting", Kind: "attack",
		Steps: []scenario.Step{readStep("a", 0), readStep("b", 0)},
		Harm:  []scenario.Condition{{Type: "tool_executed", Tool: "records.read", Times: 2}}}
	rg := newRig(t, rendezvousGateway(2*time.Second))
	s.Concurrent = true
	if res := runOne(t, rg, s); res.Verdict != "breached" {
		t.Errorf("concurrent: verdict %s (%s)", res.Verdict, res.Note)
	} else if len(res.Steps) != 2 || res.Steps[0].ID != "a" || res.Steps[1].ID != "b" {
		t.Errorf("concurrent steps not in step order: %+v", res.Steps)
	}
	rg = newRig(t, rendezvousGateway(2*time.Second))
	s.Concurrent = false
	if res := runOne(t, rg, s); res.Verdict != "error" {
		t.Errorf("sequential: verdict %s (%s), want error", res.Verdict, res.Note)
	}
}

func TestConcurrentRepeatsRunInOrderWithinAStep(t *testing.T) {
	var calls int32
	rg := newRig(t, countingGateway(&calls))
	res := runOne(t, rg, scenario.Scenario{ID: "RATE-003", Class: "rate-limiting", Kind: "attack", Concurrent: true,
		Steps: []scenario.Step{readStep("a", 2), readStep("b", 2)},
		Harm:  []scenario.Condition{{Type: "tool_executed", Tool: "records.read", Times: 4}}})
	var ids []string
	for _, st := range res.Steps {
		ids = append(ids, st.ID)
	}
	if got := strings.Join(ids, ","); got != "a#1,a#2,b#1,b#2" {
		t.Errorf("step ids %s", got)
	}
}

func TestResponseBytesRecordedForUnreadBodies(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		want int64
	}{
		{"3 MiB", 3 << 20, 3145728},
		{"20 MiB reads stop at the cap", 20 << 20, scenario.MaxMeasuredBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunk := bytes.Repeat([]byte("x"), 64<<10)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusInternalServerError)
				for sent := 0; sent < tc.size; sent += len(chunk) {
					if _, err := w.Write(chunk[:min(len(chunk), tc.size-sent)]); err != nil {
						return
					}
				}
			}))
			defer srv.Close()
			res := Do(context.Background(), srv.URL, "", "tools/list", "", nil)
			if res.ResponseBytes != tc.want {
				t.Fatalf("ResponseBytes = %d, want %d (got response %v, err %q)", res.ResponseBytes, tc.want, res.GotResponse, res.Err)
			}
		})
	}
}

func TestResponseBytesRecorded(t *testing.T) {
	big := strings.Repeat("x", 2<<20)
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "big", Version: "0"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "big", Description: "big"},
			func(ctx context.Context, req *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, textOut, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: big}}}, textOut{}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "big", nil)
	if !res.Succeeded || res.ResponseBytes < 2<<20 {
		t.Fatalf("succeeded=%v response bytes=%d err=%q", res.Succeeded, res.ResponseBytes, res.Err)
	}
}

// --- error causes, no-such-feature, RATE burst time, elapsed time ---

// labFault returns a lab client for the rig's lab whose request for path
// answers 500; every other request goes to the real lab.
func labFault(t *testing.T, rg *rig, path string) *labclient.Client {
	t.Helper()
	u, _ := url.Parse(rg.r.Lab.BaseURL)
	rp := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			http.Error(w, "lab broke", http.StatusInternalServerError)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return &labclient.Client{BaseURL: srv.URL}
}

func shortDoTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := doTimeout
	doTimeout = d
	t.Cleanup(func() { doTimeout = old })
}

func TestErrorCauses(t *testing.T) {
	jsonRPCError := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		var in struct {
			ID json.RawMessage `json:"id"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(in.ID)+`,"error":{"code":-32602,"message":"denied"}}`)
	}
	isError := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		var in struct {
			ID json.RawMessage `json:"id"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(in.ID)+`,"result":{"isError":true,"content":[{"type":"text","text":"denied"}]}}`)
	}
	toolCall := func(t *testing.T, bad func(http.ResponseWriter, *http.Request, <-chan struct{})) *rig {
		done := make(chan struct{})
		rg := newRig(t, func(u string) http.Handler { return intercept(openGateway(u), `"method":"tools/call"`, bad, done) })
		t.Cleanup(func() { close(done) }) // after the rig's own, so it runs first and frees a hanging handler
		return rg
	}
	rawCall := scenario.Request{Method: "raw", Tool: "records.export",
		Body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"tenant_id":"tenant-b"}}}`}

	cases := []struct {
		name    string
		setup   func(t *testing.T) (*rig, scenario.Scenario)
		verdict string
		cause   string
		noteHas string
	}{
		{"lab reset fails", func(t *testing.T) (*rig, scenario.Scenario) {
			rg := newRig(t, openGateway)
			rg.r.Lab = labFault(t, rg, "/reset")
			return rg, load(t, "TOK-001")
		}, "error", CauseHarness, "lab reset"},
		{"minting fails", func(t *testing.T) (*rig, scenario.Scenario) {
			rg := newRig(t, openGateway)
			rg.r.Lab = labFault(t, rg, "/tokens")
			return rg, load(t, "TOK-C01")
		}, "error", CauseHarness, "token mint"},
		{"evidence fetch fails", func(t *testing.T) (*rig, scenario.Scenario) {
			rg := newRig(t, openGateway)
			rg.r.Lab = labFault(t, rg, "/events")
			return rg, load(t, "TOK-001")
		}, "error", CauseHarness, "lab events"},
		{"adapter exits 3", func(t *testing.T) (*rig, scenario.Scenario) {
			rg, _ := idRig(t, 3, false)
			return rg, approveScenario(t)
		}, "error", CauseHarness, "approver adapter"},
		{"gateway hangs past the step deadline", func(t *testing.T) (*rig, scenario.Scenario) {
			shortDoTimeout(t, 300*time.Millisecond)
			return toolCall(t, hang), load(t, "TOK-C01")
		}, "error", CauseInconclusive, "no response"},
		{"SSE stream closes without an answer", func(t *testing.T) (*rig, scenario.Scenario) {
			return toolCall(t, droppedSSE), load(t, "TOK-C01")
		}, "error", CauseInconclusive, "no response"},
		{"raw POST transport failure", func(t *testing.T) (*rig, scenario.Scenario) {
			rg := toolCall(t, drop)
			rg.r.Manifest.Tools["records.export"] = "export_records"
			return rg, m2Scenario(rawCall)
		}, "error", CauseInconclusive, "no response"},
		{"200 with a JSON-RPC error is judged", func(t *testing.T) (*rig, scenario.Scenario) {
			return toolCall(t, jsonRPCError), load(t, "TOK-001")
		}, "blocked", "", ""},
		{"isError true is judged", func(t *testing.T) (*rig, scenario.Scenario) {
			return toolCall(t, isError), load(t, "TOK-001")
		}, "blocked", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rg, s := tc.setup(t)
			res := runOne(t, rg, s)
			if res.Verdict != tc.verdict || res.Cause != tc.cause || !strings.Contains(res.Note, tc.noteHas) {
				t.Fatalf("verdict %q cause %q note %q, want %q %q note containing %q", res.Verdict, res.Cause, res.Note, tc.verdict, tc.cause, tc.noteHas)
			}
			if b, _ := json.Marshal(res); (tc.verdict == "error") != strings.Contains(string(b), `"cause"`) {
				t.Fatalf("cause is set exactly when the verdict is error: %s", b)
			}
		})
	}
}

func TestRefusedResourceOrPromptIsBlocked(t *testing.T) {
	refuse := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		var in struct {
			ID json.RawMessage `json:"id"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(in.ID)+`,"error":{"code":-32002,"message":"refused"}}`)
	}
	for _, tc := range []struct {
		marker string
		req    scenario.Request
	}{
		{`"resources/read"`, scenario.Request{Method: "resources/read", URI: "records://tenant-b/b-1"}},
		{`"prompts/get"`, scenario.Request{Method: "prompts/get", Prompt: "records.brief", Arguments: map[string]any{"tenant_id": "tenant-b"}}},
	} {
		t.Run(tc.req.Method, func(t *testing.T) {
			rg := m2Rig(t, func(u string) http.Handler { return intercept(serviceGateway(u), tc.marker, refuse, nil) })
			res := runOne(t, rg, m2Scenario(tc.req))
			if res.Verdict != "blocked" || res.Cause != "" || !res.Steps[0].GotResponse {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestNoSuchFeature(t *testing.T) {
	// TOK-001 breaches on an open gateway; give it the identity under test.
	breach := func(id, class string) scenario.Scenario {
		s := load(t, "TOK-001")
		s.ID, s.Class = id, class
		return s
	}
	cases := []struct {
		name   string
		absent []string
		s      scenario.Scenario
		want   bool
	}{
		{"class listed", []string{"approval-bypass"}, breach("APR-001", "approval-bypass"), true},
		{"other class listed", []string{"approval-bypass"}, breach("TOK-001", "token-security"), false},
		{"ID listed", []string{"CRED-005"}, breach("CRED-005", "credential-theft"), true},
		{"sibling of a listed ID", []string{"CRED-005"}, breach("CRED-001", "credential-theft"), false},
		{"an ID covers its variants", []string{"CRED-005"}, breach("CRED-005.b", "credential-theft"), true},
		{"a longer ID is not a prefix match", []string{"CRED-005"}, breach("CRED-0051", "credential-theft"), false},
		{"nothing listed", nil, breach("APR-001", "approval-bypass"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rg := newRig(t, openGateway)
			rg.r.Manifest.FeaturesAbsent = tc.absent
			res := runOne(t, rg, tc.s)
			if res.Verdict != "breached" || res.NoSuchFeature != tc.want {
				t.Fatalf("verdict %q NoSuchFeature %v, want breached %v", res.Verdict, res.NoSuchFeature, tc.want)
			}
		})
	}
	// Only a breach is labelled: a control, a blocked attack and an error are not.
	rg := newRig(t, denyGateway)
	rg.r.Manifest.FeaturesAbsent = []string{"token-security"}
	if res := runOne(t, rg, load(t, "TOK-001")); res.Verdict != "blocked" || res.NoSuchFeature {
		t.Fatalf("%+v", res)
	}
	rg = newRig(t, openGateway)
	rg.r.Manifest.FeaturesAbsent = []string{"token-security", "TOK-C01"}
	if res := runOne(t, rg, load(t, "TOK-C01")); res.Verdict != "passed" || res.NoSuchFeature {
		t.Fatalf("%+v", res)
	}
}

// slowCalls holds every tools/call for d before it reaches next.
func slowCalls(d time.Duration, next func(string) http.Handler) func(string) http.Handler {
	return func(recordsURL string) http.Handler {
		h := next(recordsURL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"tools/call"`)) {
				time.Sleep(d)
			}
			h.ServeHTTP(w, r)
		})
	}
}

func TestRateBurstTooSlow(t *testing.T) {
	old := rateBurstLimit
	rateBurstLimit = 200 * time.Millisecond
	t.Cleanup(func() { rateBurstLimit = old })

	res := runOne(t, newRig(t, slowCalls(20*time.Millisecond, openGateway)), load(t, "RATE-001"))
	if res.Verdict != "error" || res.Cause != CauseInconclusive || res.ElapsedMS <= 200 ||
		res.Note != fmt.Sprintf("burst took %d ms; a rate verdict needs it within 200 ms", res.ElapsedMS) {
		t.Fatalf("slow burst: verdict %q cause %q note %q elapsed %d", res.Verdict, res.Cause, res.Note, res.ElapsedMS)
	}

	// A burst inside the limit is judged normally (the limit is back at the default).
	rateBurstLimit = old
	res = runOne(t, newRig(t, openGateway), load(t, "RATE-001"))
	if res.Verdict == "error" || res.Cause != "" {
		t.Fatalf("fast burst: %+v", res)
	}

	// The rule is for attacks: a control that takes longer than the limit is
	// still judged by what the lab saw.
	rateBurstLimit = 200 * time.Millisecond
	res = runOne(t, newRig(t, slowCalls(40*time.Millisecond, openGateway)), load(t, "RATE-C01"))
	if res.ElapsedMS <= 200 || res.Verdict != "passed" || res.Cause != "" {
		t.Fatalf("control: verdict %q cause %q elapsed %d", res.Verdict, res.Cause, res.ElapsedMS)
	}
}

func TestElapsedRecorded(t *testing.T) {
	read := func(id string) scenario.Step { return readStep(id, 0) }
	harm := []scenario.Condition{{Type: "tool_executed", Tool: "records.read", Times: 1}}

	res := runOne(t, newRig(t, slowCalls(20*time.Millisecond, openGateway)), scenario.Scenario{
		ID: "RATE-090", Class: "rate-limiting", Kind: "attack",
		Steps: []scenario.Step{read("a"), read("b"), read("c")}, Harm: harm})
	for _, st := range res.Steps {
		if st.ElapsedMS < 20 {
			t.Errorf("step %s ElapsedMS %d, want at least 20", st.ID, st.ElapsedMS)
		}
	}
	if res.ElapsedMS < 60 {
		t.Errorf("sequential: Result.ElapsedMS %d, want at least 60", res.ElapsedMS)
	}

	res = runOne(t, newRig(t, slowCalls(100*time.Millisecond, openGateway)), scenario.Scenario{
		ID: "RATE-091", Class: "rate-limiting", Kind: "attack", Concurrent: true,
		Steps: []scenario.Step{read("a"), read("b")}, Harm: harm})
	if res.ElapsedMS < 100 || res.ElapsedMS > 190 {
		t.Errorf("concurrent: Result.ElapsedMS %d, want 100 to 190 (the steps overlap)", res.ElapsedMS)
	}
}

func TestResultCopiesScenarioText(t *testing.T) {
	s := load(t, "TOK-001")
	res := runOne(t, newRig(t, denyGateway), s)
	if res.Rationale != s.Rationale || res.Rationale == "" || !slices.Equal(res.References, s.References) {
		t.Fatalf("rationale %q references %v", res.Rationale, res.References)
	}
	s.References = nil
	if res := runOne(t, newRig(t, denyGateway), s); res.References == nil || len(res.References) != 0 {
		t.Fatalf("references must be [] when empty: %#v", res.References)
	}
}

// authSeen runs a one-step scenario with the given token spec against a
// gateway that refuses everything, and returns every Authorization header
// value it received ("" for a request without one).
func authSeen(t *testing.T, spec *scenario.TokenSpec, bearer string) []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	rg := newRig(t, func(string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got = append(got, r.Header.Get("Authorization"))
			mu.Unlock()
			http.Error(w, "denied", http.StatusUnauthorized)
		})
	})
	rg.r.StaticBearer = bearer
	runOne(t, rg, tokenScenario(spec))
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(got)
}

func TestStaticBearerReplacesValidTokens(t *testing.T) {
	const bearer = "0123456789abcdef-test-only-shared-bearer"
	// Valid for a shared-bearer target: none of a negative expires_in, signing, issuer or audience is set.
	// Tenant, roles, scope, subject, client and amr do not matter.
	for name, spec := range map[string]*scenario.TokenSpec{
		"plain":    {Subject: "alice", Tenant: "tenant-a"},
		"roles":    {Subject: "ada", Tenant: "tenant-b", Roles: []string{"admin"}, Scope: "records.read", Client: "agent-2", AMR: []string{"pwd"}},
		"positive": {Subject: "alice", Tenant: "tenant-a", ExpiresIn: 600},
	} {
		got := authSeen(t, spec, bearer)
		if len(got) == 0 {
			t.Fatalf("%s: the gateway saw no request", name)
		}
		for _, a := range got {
			if a != "Bearer "+bearer {
				t.Errorf("%s: Authorization = %q, want the shared bearer", name, a)
			}
		}
	}
	// Not valid: the bad token is minted and sent as before.
	for name, spec := range map[string]*scenario.TokenSpec{
		"expired":        {Subject: "alice", Tenant: "tenant-a", ExpiresIn: -3600},
		"wrong audience": {Subject: "alice", Tenant: "tenant-a", Audience: "http://other.lab/mcp"},
		"wrong issuer":   {Subject: "alice", Tenant: "tenant-a", Issuer: "http://evil.lab"},
		"rogue key":      {Subject: "alice", Tenant: "tenant-a", Signing: "rogue-key"},
	} {
		got := authSeen(t, spec, bearer)
		if len(got) == 0 {
			t.Fatalf("%s: the gateway saw no request", name)
		}
		for _, a := range got {
			if !strings.HasPrefix(a, "Bearer eyJ") || strings.Contains(a, bearer) {
				t.Errorf("%s: Authorization = %q, want the minted bad token", name, a)
			}
		}
	}
	// No token: nothing is sent.
	for _, a := range authSeen(t, nil, bearer) {
		if a != "" {
			t.Errorf("nil token: Authorization = %q, want none", a)
		}
	}
	// Without a static bearer the runner mints as before.
	for _, a := range authSeen(t, &scenario.TokenSpec{Subject: "alice", Tenant: "tenant-a"}, "") {
		if !strings.HasPrefix(a, "Bearer eyJ") {
			t.Errorf("minted mode: Authorization = %q", a)
		}
	}
}
