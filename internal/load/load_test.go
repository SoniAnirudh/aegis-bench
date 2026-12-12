// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/compose"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

func TestPercentilesExact(t *testing.T) {
	var d []time.Duration
	for i := 1000; i >= 1; i-- { // unsorted on purpose
		d = append(d, ms(i))
	}
	p := summarize(d, 0, time.Second)
	if p.P50 != ms(500) || p.P90 != ms(900) || p.P99 != ms(990) || p.Max != ms(1000) || p.Samples != 1000 {
		t.Fatalf("%+v", p)
	}
}

// phaseOf runs one phase of calls (a fake per agent) with no stats sampler.
func phaseOf(t *testing.T, calls []func(context.Context) error, warmup, duration time.Duration) Phase {
	t.Helper()
	return runPhase(context.Background(), calls, warmup, duration, nil)
}

func TestWarmupExcluded(t *testing.T) {
	t0 := time.Now()
	var total, inWarmup atomic.Int64
	call := func(context.Context) error {
		total.Add(1)
		time.Sleep(time.Millisecond)
		if time.Since(t0) < 150*time.Millisecond {
			inWarmup.Add(1)
			return errors.New("a warm-up call fails here")
		}
		return nil
	}
	p := phaseOf(t, []func(context.Context) error{call}, 200*time.Millisecond, 200*time.Millisecond)
	if p.Errors != 0 {
		t.Fatalf("a warm-up error was counted: %+v", p)
	}
	if p.Samples == 0 || int64(p.Samples) > total.Load()-inWarmup.Load() {
		t.Fatalf("samples %d, calls %d, warm-up calls %d", p.Samples, total.Load(), inWarmup.Load())
	}
}

func TestErrorsCountedApart(t *testing.T) {
	var n atomic.Int64
	call := func(context.Context) error {
		if n.Add(1)%10 == 0 {
			time.Sleep(60 * time.Millisecond) // a slow failure must not reach the latency
			return errors.New("boom")
		}
		time.Sleep(time.Millisecond)
		return nil
	}
	p := phaseOf(t, []func(context.Context) error{call, call}, 0, 600*time.Millisecond)
	if p.Errors == 0 || p.Samples < 100 {
		t.Fatalf("%+v", p)
	}
	if r := p.ErrorRate(); r < 0.08 || r > 0.1 {
		t.Fatalf("error rate %v (%+v)", r, p)
	}
	if p.Max > 40*time.Millisecond {
		t.Fatalf("latency includes failed calls: %+v", p)
	}
	if p.ErrorSample != "boom" {
		t.Fatalf("error sample %q", p.ErrorSample)
	}
}

func TestAddedLatency(t *testing.T) {
	pt := newPoint(8, Phase{P50: ms(1), P99: ms(2)}, Phase{P50: ms(4), P99: ms(9)})
	if pt.AddedP50 != ms(3) || pt.AddedP99 != ms(7) || pt.Concurrency != 8 {
		t.Fatalf("%+v", pt)
	}
}

// ---- fakes for a whole run ----

var sessionSeq atomic.Int64

type seen struct {
	Auth, Tool, Session string
}

// stack is a fake lab, gateway and direct records server sharing one event log.
type stack struct {
	t       *testing.T
	mu      sync.Mutex
	events  []string
	gateway []seen
	direct  []seen
	minted  []lab.MintRequest
	lab     *httptest.Server
	gw      *httptest.Server
	dr      *httptest.Server
	failGW  func() bool
	bearer  string       // when set, the gateway accepts exactly this bearer
	gen     atomic.Int64 // the IdP's key generation: every `up` re-keys it
}

func (s *stack) log(e string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e == "direct" || e == "gateway" {
		if n := len(s.events); n > 0 && s.events[n-1] == e {
			return
		}
	}
	s.events = append(s.events, e)
}

func (s *stack) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.events...)
}

func mcpHandler(s *stack, kind string, rec *[]seen) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			return
		}
		if kind == "gateway" { // a token of an earlier gateway lifetime is not valid
			if s.bearer != "" {
				if r.Header.Get("Authorization") != "Bearer "+s.bearer {
					http.Error(w, "invalid token", http.StatusUnauthorized)
					return
				}
			} else if !strings.HasSuffix(r.Header.Get("Authorization"), fmt.Sprintf(".%d", s.gen.Load())) {
				http.Error(w, "invalid token", http.StatusUnauthorized)
				return
			}
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("sess-%d", sessionSeq.Add(1)))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			s.log(kind)
			s.mu.Lock()
			*rec = append(*rec, seen{r.Header.Get("Authorization"), req.Params.Name, r.Header.Get("Mcp-Session-Id")})
			s.mu.Unlock()
			time.Sleep(time.Millisecond)
			if kind == "gateway" && s.failGW != nil && s.failGW() {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32001,"message":"denied"}}`, req.ID)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream") // the SSE form must parse too
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"[]\"}]}}\n\n", req.ID)
		default:
			http.Error(w, "unexpected "+req.Method, http.StatusBadRequest)
		}
	})
}

func newStack(t *testing.T) *stack {
	s := &stack{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) { s.log("reset") })
	mux.HandleFunc("/tokens", func(w http.ResponseWriter, r *http.Request) {
		var m lab.MintRequest
		_ = json.NewDecoder(r.Body).Decode(&m)
		s.mu.Lock()
		s.minted = append(s.minted, m)
		s.mu.Unlock()
		fmt.Fprintf(w, `{"token":"tok.%s.%s.%s.%d"}`, m.Subject, m.Tenant, m.ClientID, s.gen.Load())
	})
	s.lab = httptest.NewServer(mux)
	s.gw = httptest.NewServer(mcpHandler(s, "gateway", &s.gateway))
	s.dr = httptest.NewServer(mcpHandler(s, "direct", &s.direct))
	t.Cleanup(func() { s.lab.Close(); s.gw.Close(); s.dr.Close() })
	return s
}

const loadManifest = `name: fake
endpoint: %s/mcp
audience: http://gateway.lab:8080/mcp
profiles: [hardened]
tools:
  records.list: records__list_records
load:
  off_profile: load-off
  on_description: policy and rate limits on
  off_description: nothing on
`

func writeTarget(t *testing.T, endpoint string) *target.Manifest {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(fmt.Sprintf(loadManifest, endpoint)), 0o644))
	must(os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services: {}\n"), 0o644))
	for _, p := range []string{"hardened", "load-off"} {
		must(os.Mkdir(filepath.Join(dir, p), 0o755))
		must(os.WriteFile(filepath.Join(dir, p, "x.yaml"), []byte(p), 0o644))
	}
	m, err := target.Load(dir)
	must(err)
	return m
}

type fakeExec struct {
	s     *stack
	mu    sync.Mutex
	calls [][]string
	// answer overrides the answer for a command; ok false falls through.
	answer func(name string, args []string) ([]byte, error, bool)
}

func (f *fakeExec) exec(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	if f.answer != nil {
		if out, err, ok := f.answer(name, args); ok {
			return out, err
		}
	}
	has := func(a string) bool {
		for _, x := range args {
			if x == a {
				return true
			}
		}
		return false
	}
	switch {
	case name == "sysctl":
		if has("machdep.cpu.brand_string") {
			return []byte("Fake CPU 9000\n"), nil
		}
		return []byte("17179869184\n"), nil
	case name == "docker" && has("down"):
		f.s.log("down")
	case name == "docker" && has("up"):
		f.s.gen.Add(1)
		f.s.log("up")
	case name == "docker" && has("ps"):
		return []byte("c0ffee\n"), nil
	case name == "docker" && has("stats"):
		return []byte(`{"CPUPerc":"12.50%","MemUsage":"64MiB / 2GiB"}` + "\n"), nil
	case name == "docker" && has("info"):
		return []byte("Docker Desktop\n"), nil
	}
	return nil, nil
}

func (f *fakeExec) project(m *target.Manifest) func(string) *compose.Project {
	return func(profile string) *compose.Project {
		return &compose.Project{Name: "aegis-bench", Files: []string{"/lab.yaml", filepath.Join(m.Dir, "compose.yaml")},
			Dir: m.Dir, Env: map[string]string{"AEGIS_BENCH_PROFILE": profile}, Exec: f.exec}
	}
}

func (s *stack) config(t *testing.T, f *fakeExec, profiles ...string) Config {
	m := writeTarget(t, s.gw.URL)
	return Config{
		Manifest: m, Dir: m.Dir, Profile: "hardened",
		Concurrency: []int{1, 2}, Warmup: 20 * time.Millisecond, Duration: 120 * time.Millisecond,
		Lab: &labclient.Client{BaseURL: s.lab.URL}, Exec: f.exec, Project: f.project(m),
		DirectURL: s.dr.URL + "/mcp", SampleEvery: 20 * time.Millisecond,
		ReadyLimit: 2 * time.Second, Command: []string{"aegis-bench", "load"},
		Run: &provenance.RunManifest{RunID: "r1"}, Stderr: io.Discard,
	}
}

func TestLoadStartsFresh(t *testing.T) {
	s := newStack(t)
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Concurrency = []int{1}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// "gateway" right after "up" is the readiness probe, not a phase.
	phases := []string{"reset", "direct", "reset", "gateway"}
	want := []string{"down", "up", "gateway"}
	want = append(want, phases...)
	want = append(want, "down", "up", "gateway")
	want = append(want, phases...)
	want = append(want, "down")
	if got := s.snapshot(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("events\n got %v\nwant %v", got, want)
	}
}

func TestAgentsUseOwnTenant(t *testing.T) {
	s := newStack(t)
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Concurrency = []int{4}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(s.gateway) == 0 || len(s.direct) == 0 {
		t.Fatalf("calls: gateway %d direct %d", len(s.gateway), len(s.direct))
	}
	sessions := map[string]string{} // session -> auth
	for _, c := range s.gateway {
		if c.Tool != "records__list_records" {
			t.Fatalf("gateway call %+v is not the manifest's records.list", c)
		}
		parts := strings.Split(strings.TrimPrefix(c.Auth, "Bearer "), ".") // tok.subject.tenant.client
		if len(parts) != 5 || parts[3] != "load-agent" || !strings.HasPrefix(parts[1], "load-") {
			t.Fatalf("auth %q", c.Auth)
		}
		var n int
		fmt.Sscanf(parts[1], "load-%d", &n)
		wantTenant := "tenant-a"
		if n%2 == 1 {
			wantTenant = "tenant-b"
		}
		if parts[2] != wantTenant {
			t.Fatalf("agent %d used tenant %s, want %s", n, parts[2], wantTenant)
		}
		if prev, ok := sessions[c.Session]; ok && prev != c.Auth {
			t.Fatalf("a session served two agents")
		}
		sessions[c.Session] = c.Auth
	}
	for _, c := range s.direct {
		if c.Tool != "list_records" {
			t.Fatalf("direct call %+v", c)
		}
		if c.Auth != "Bearer lab-records-key-tenant-a" && c.Auth != "Bearer lab-records-key-tenant-b" {
			t.Fatalf("direct auth %q", c.Auth)
		}
	}
	for _, m := range s.minted {
		if m.ExpiresIn != 3600 || m.ClientID != "load-agent" || len(m.Audience) != 1 || m.Audience[0] != "http://gateway.lab:8080/mcp" {
			t.Fatalf("mint %+v", m)
		}
	}
	if len(s.minted) != 8 { // once for each gateway lifetime (two profiles), not for each phase
		t.Fatalf("minted %d tokens, want 8", len(s.minted))
	}
}

func TestLoadReportNamesEverything(t *testing.T) {
	s := newStack(t)
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Schema != SchemaID || rep.Target != "fake" || rep.Workload != "records.list, 2 tenants" ||
		rep.Warmup != cfg.Warmup || rep.Duration != cfg.Duration || rep.Run == nil {
		t.Fatalf("%+v", rep)
	}
	h := rep.Host
	// The host facts come from sysctl on macOS and from /proc on Linux, so only
	// the fake's Docker answer and the sanity of the numbers hold everywhere.
	if h.CPU == "" || h.Cores < 1 || h.MemoryBytes <= 0 || h.DockerInVM == nil || !*h.DockerInVM {
		t.Fatalf("host %+v", h)
	}
	if want := GatherHost(context.Background(), f.exec); h.CPU != want.CPU || h.MemoryBytes != want.MemoryBytes || h.Cores != want.Cores {
		t.Fatalf("host %+v, GatherHost says %+v", h, want)
	}
	if runtime.GOOS == "darwin" && (h.CPU != "Fake CPU 9000" || h.MemoryBytes != 17179869184) {
		t.Fatalf("host %+v, want the fake sysctl values", h)
	}
	if len(rep.Profiles) != 2 || rep.Profiles[0].Profile != "hardened" || rep.Profiles[1].Profile != "load-off" {
		t.Fatalf("profiles %+v", rep.Profiles)
	}
	if rep.Profiles[0].WhatIsOn != "policy and rate limits on" || rep.Profiles[1].WhatIsOn != "nothing on" {
		t.Fatalf("what is on: %q / %q", rep.Profiles[0].WhatIsOn, rep.Profiles[1].WhatIsOn)
	}
	for _, pr := range rep.Profiles {
		if pr.Config.Profile != pr.Profile || !strings.HasPrefix(pr.Config.Hash, "sha256:") {
			t.Fatalf("config %+v", pr.Config)
		}
		if len(pr.Points) != 2 || pr.Points[0].Concurrency != 1 || pr.Points[1].Concurrency != 2 {
			t.Fatalf("points %+v", pr.Points)
		}
		for _, pt := range pr.Points {
			for _, ph := range []Phase{pt.Direct, pt.Gateway} {
				if ph.Samples == 0 || ph.P50 <= 0 || ph.Throughput <= 0 {
					t.Fatalf("empty phase %+v", ph)
				}
			}
			if pt.Gateway.CPU == nil || pt.Gateway.CPU.Max != 12.5 || pt.Gateway.Memory == nil || pt.Gateway.Memory.Max != 64*1024*1024 {
				t.Fatalf("gateway stats %+v %+v", pt.Gateway.CPU, pt.Gateway.Memory)
			}
			if pt.Direct.CPU != nil {
				t.Fatal("a direct phase has no container to sample")
			}
		}
	}
	if rep.Run.Config.Profile != "hardened" || rep.Run.Config.Hash != rep.Profiles[0].Config.Hash {
		t.Fatalf("run config %+v", rep.Run.Config)
	}
}

func TestStatsUnavailable(t *testing.T) {
	s := newStack(t)
	for name, answer := range map[string]func(string, []string) ([]byte, error, bool){
		"no docker binary": func(n string, a []string) ([]byte, error, bool) {
			if n == "docker" && len(a) > 0 && (contains(a, "stats") || contains(a, "ps")) {
				return nil, &exec.Error{Name: "docker", Err: exec.ErrNotFound}, true
			}
			return nil, nil, false
		},
		"empty ps -q": func(n string, a []string) ([]byte, error, bool) {
			if n == "docker" && contains(a, "ps") {
				return []byte("\n"), nil, true
			}
			return nil, nil, false
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeExec{s: s, answer: answer}
			cfg := s.config(t, f)
			cfg.Concurrency = []int{1}
			rep, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			g := rep.Profiles[0].Points[0].Gateway
			if g.CPU != nil || g.Memory != nil || g.StatsUnavailable == "" {
				t.Fatalf("want null stats with a reason: %+v", g)
			}
			if g.Samples == 0 || g.P50 <= 0 {
				t.Fatalf("latency must still be reported: %+v", g)
			}
			b, _ := json.Marshal(g)
			if !strings.Contains(string(b), `"cpu":null`) {
				t.Fatalf("cpu is not a JSON null: %s", b)
			}
		})
	}
}

func TestGatewayErrorsAreCountedNotTimed(t *testing.T) {
	s := newStack(t)
	var n atomic.Int64
	s.failGW = func() bool { return n.Add(1)%2 == 0 }
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Concurrency = []int{1}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	g := rep.Profiles[0].Points[0].Gateway
	if g.Errors == 0 || g.Samples == 0 || g.ErrorSample == "" || !strings.Contains(g.ErrorSample, "denied") {
		t.Fatalf("%+v", g)
	}
}

func TestRunRefusesWhatCannotBeMeasured(t *testing.T) {
	s := newStack(t)
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Manifest.Load = nil
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "load") {
		t.Fatalf("a manifest with no load block: %v", err)
	}
	cfg = s.config(t, f)
	cfg.Profile = "load-off"
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Fatal("the measured profile may not be the off profile")
	}
	cfg = s.config(t, f)
	delete(cfg.Manifest.Tools, "records.list")
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "records.list") {
		t.Fatalf("a manifest with no records.list: %v", err)
	}
}

func TestParseConcurrency(t *testing.T) {
	got, err := ParseConcurrency("1, 8,32")
	if err != nil || len(got) != 3 || got[2] != 32 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "0", "a", "1,,2", "-1", "1,1"} {
		if _, err := ParseConcurrency(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// The lab's IdP is re-keyed by every `up`: a token minted for the first
// profile's gateway is invalid on the second's. A run must mint again.
func TestTokensDoNotSurviveATeardown(t *testing.T) {
	s := newStack(t)
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Concurrency = []int{1}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if g := rep.Profiles[1].Points[0].Gateway; g.Samples == 0 || g.Errors != 0 {
		t.Fatalf("the off profile's gateway refused its tokens: %+v", g)
	}
}

func TestLoadStaticBearer(t *testing.T) {
	const bearer = "static-bearer-test-only-0123456789abcdef"
	s := newStack(t)
	s.bearer = bearer
	f := &fakeExec{s: s}
	cfg := s.config(t, f)
	cfg.Concurrency = []int{4}
	cfg.StaticBearer = bearer
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.gateway) == 0 || len(s.direct) == 0 {
		t.Fatalf("calls: gateway %d direct %d", len(s.gateway), len(s.direct))
	}
	for _, c := range s.gateway {
		if c.Auth != "Bearer "+bearer {
			t.Fatalf("gateway-phase request carried %q, want exactly the bearer", c.Auth)
		}
	}
	// The direct phase is unchanged: the lab's per-tenant keys.
	for _, c := range s.direct {
		if c.Auth != "Bearer lab-records-key-tenant-a" && c.Auth != "Bearer lab-records-key-tenant-b" {
			t.Fatalf("direct auth %q", c.Auth)
		}
	}
	if len(s.minted) != 0 {
		t.Fatalf("minted %d tokens, want none", len(s.minted))
	}
	for _, p := range rep.Profiles {
		for _, pt := range p.Points {
			if pt.Gateway.Samples == 0 || pt.Gateway.Errors != 0 {
				t.Fatalf("gateway phase %+v", pt.Gateway)
			}
		}
	}
}
