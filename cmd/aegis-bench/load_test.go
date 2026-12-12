// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/load"
)

const loadTargetManifest = `name: fake
endpoint: %s/mcp
audience: http://gateway.lab:8080/mcp
profiles: [default]
tools:
  records.list: list_records
load:
  off_profile: load-off
  on_description: protections on
  off_description: protections off
`

// loadTarget is a target with a load block, its default and load-off
// profiles, and the gateway at endpoint.
func loadTarget(t *testing.T, endpoint string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.yaml", fmt.Sprintf(loadTargetManifest, endpoint))
	write("compose.yaml", "services: {}\n")
	write("default/a.yaml", "a")
	write("load-off/a.yaml", "b")
	return dir
}

func TestLoadRefusals(t *testing.T) {
	dir := loadTarget(t, "http://127.0.0.1:1")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no target":          {[]string{"load"}, "--target"},
		"no load block":      {[]string{"load", "--target", targetDir(t)}, "load block"},
		"unlisted profile":   {[]string{"load", "--target", dir, "--profile", "hardened"}, "default"},
		"off profile":        {[]string{"load", "--target", dir, "--profile", "load-off"}, "default"},
		"bad concurrency":    {[]string{"load", "--target", dir, "--concurrency", "0"}, "concurrency"},
		"bad duration":       {[]string{"load", "--target", dir, "--duration", "0s"}, "duration"},
		"keep is not a flag": {[]string{"load", "--target", dir, "--keep"}, "keep"},
		"no-compose neither": {[]string{"load", "--target", dir, "--no-compose"}, "no-compose"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeDocker{}
			code, _, stderr := runCLI(t, f, tc.args...)
			if code != 3 {
				t.Fatalf("code %d", code)
			}
			oneLine(t, stderr, tc.want)
			if len(f.calls) != 0 {
				t.Fatal("docker called")
			}
		})
	}
}

// run --profile load-off stays refused: off_profile is not a profile.
func TestRunRefusesOffProfile(t *testing.T) {
	dir := loadTarget(t, "http://127.0.0.1:1")
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "run", "--target", dir, "--profile", "load-off")
	if code != 3 {
		t.Fatalf("code %d", code)
	}
	oneLine(t, stderr, "it lists: default")
	if len(f.calls) != 0 {
		t.Fatal("docker called")
	}
}

// fakeLoadStack is a lab control API and one MCP server answering both the
// gateway's and the records server's calls.
func fakeLoadStack(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/reset", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"version":"x"}`) })
	mux.HandleFunc("/tokens", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"token":"t"}`) })
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "s")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25"}}`, req.ID)
		case "tools/call":
			time.Sleep(time.Millisecond)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`, req.ID)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLoadEndToEnd(t *testing.T) {
	srv := fakeLoadStack(t)
	oldLab, oldDirect := labURL, directURL
	labURL, directURL = srv.URL, srv.URL+"/mcp"
	t.Cleanup(func() { labURL, directURL = oldLab, oldDirect })
	dir := loadTarget(t, srv.URL)
	out := filepath.Join(t.TempDir(), "load.json")
	f := &fakeDocker{}
	code, stdout, stderr := runCLI(t, f, "load", "--target", dir, "--concurrency", "1,2",
		"--warmup", "10ms", "--duration", "100ms", "--out", out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	for _, want := range []string{"profile default", "profile load-off", "protections on", "protections off", "added p99"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep load.Report
	if err := json.Unmarshal(b, &rep); err != nil || rep.Schema != load.SchemaID || len(rep.Profiles) != 2 {
		t.Fatalf("%v %s", err, b)
	}
	if rep.Run.Config.Profile != "default" || rep.Run.Gateway.Name != "fake" {
		t.Fatalf("run %+v", rep.Run)
	}
	// no --keep: the stack is down at the end
	last := f.calls[len(f.calls)-1]
	if last[len(last)-1] != "--remove-orphans" {
		t.Fatalf("the last docker call is %v, want down -v --remove-orphans", last)
	}

	// report reads the load JSON beside a run report, by schema
	var term, errb strings.Builder
	if code := run([]string{"report", out}, &term, &errb, nil); code != 0 || !strings.Contains(term.String(), "profile load-off") {
		t.Fatalf("report: %d %s %s", code, term.String(), errb.String())
	}
	page := filepath.Join(t.TempDir(), "p.html")
	if code := run([]string{"report", "--html", page, out}, &term, &errb, nil); code != 0 {
		t.Fatalf("report --html: %d %s", code, errb.String())
	}
	h, _ := os.ReadFile(page)
	if !strings.Contains(string(h), `id="speed-1"`) || !strings.Contains(string(h), "How much slower is it with a gateway?") {
		t.Fatal("the page has no load section")
	}
}

const staticBearerLoad = "7c1e5a90b3d24f68a1c0e9d7b5f3a2c4e6d8b0a1c3e5f7092b4d6f8a0c2e4b61" // test-only, not a JWT shape

// staticLoadTarget is loadTarget with the static-bearer mode.
func staticLoadTarget(t *testing.T, endpoint string) string {
	t.Helper()
	dir := loadTarget(t, endpoint)
	p := filepath.Join(dir, "manifest.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, "credential_mode: static_bearer\nstatic_bearer: {env: AEGIS_BENCH_TEST_LOAD_BEARER}\n"...)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadStaticBearerEmptyVar(t *testing.T) {
	t.Setenv("AEGIS_BENCH_TEST_LOAD_BEARER", "")
	f := &fakeDocker{}
	code, _, stderr := runCLI(t, f, "load", "--target", staticLoadTarget(t, "http://127.0.0.1:1"))
	if code != 3 {
		t.Fatalf("code %d", code)
	}
	oneLine(t, stderr, "AEGIS_BENCH_TEST_LOAD_BEARER")
	if len(f.calls) != 0 {
		t.Fatal("docker was touched")
	}
}

// A gateway that echoes the bearer it received in its errors: the load report
// holds the echo in its error samples unless the bearer is redacted by value.
func TestLoadStaticBearerNeverReported(t *testing.T) {
	t.Setenv("AEGIS_BENCH_TEST_LOAD_BEARER", staticBearerLoad)
	var probed atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/reset", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"version":"x"}`) })
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		auth := r.Header.Get("Authorization")
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "s")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25"}}`, req.ID)
		case "tools/call":
			if strings.Contains(auth, staticBearerLoad) && probed.Add(1)%2 == 1 { // every other call, so the readiness probe passes on a retry: answer a refusal that quotes the header
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32001,"message":"denied for %s"}}`, req.ID, auth)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`, req.ID)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	oldLab, oldDirect := labURL, directURL
	labURL, directURL = srv.URL, srv.URL+"/mcp"
	t.Cleanup(func() { labURL, directURL = oldLab, oldDirect })
	dir := staticLoadTarget(t, srv.URL)
	out := filepath.Join(t.TempDir(), "load.json")
	code, stdout, stderr := runCLI(t, &fakeDocker{}, "load", "--target", dir, "--concurrency", "1",
		"--warmup", "10ms", "--duration", "100ms", "--out", out)
	b, _ := os.ReadFile(out)
	if code != 0 {
		t.Fatalf("code %d: %s\n%s", code, stderr, b)
	}
	if strings.Contains(string(b), staticBearerLoad) || strings.Contains(stdout, staticBearerLoad) || strings.Contains(stderr, staticBearerLoad) {
		t.Fatalf("the bearer is in the output:\n%s\n%s", stdout, b)
	}
	if !strings.Contains(string(b), "denied for Bearer [redacted]") {
		t.Fatalf("the error sample is missing or not redacted:\n%s", b)
	}
}
