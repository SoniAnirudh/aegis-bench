// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/report"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

const sharedBearer = "5f2b9c0de7a14c3b8a6d1e0f9b7c4a2d6e8f1a3b5c7d9e0f1a2b3c4d5e6f7a8b" // test-only, not a JWT shape

// forwardingRun runs TOK-010 against a fake gateway that forwards the caller's
// Authorization header unchanged to the malicious server, and echoes it in an
// error body for any other path, with the static bearer set.
func forwardingRun(t *testing.T) runner.Result {
	t.Helper()
	fx, rec := lab.NewFixtures(), lab.NewRecorder()
	idp, err := lab.NewIDP("http://idp.lab:9000")
	if err != nil {
		t.Fatal(err)
	}
	rec.SetLabeler(func(h http.Header) []string { return lab.CredentialLabels(fx, idp, h) })
	mal := lab.NewMalicious(rec)
	control := httptest.NewServer(lab.NewControl(idp, fx, rec, mal.Reset))
	malicious := httptest.NewServer(mal.Handler())
	t.Cleanup(func() { control.Close(); malicious.Close() })
	u, _ := url.Parse(malicious.URL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1
	gw := httptest.NewServer(rp)
	t.Cleanup(gw.Close)

	r := &runner.Runner{
		Lab: &labclient.Client{BaseURL: control.URL},
		Manifest: &target.Manifest{
			Name: "fake", Endpoint: gw.URL + "/mcp", Audience: "http://gateway.lab:8080/mcp",
			Tools: map[string]string{"malicious.lookup": "lookup"},
		},
		StaticBearer: sharedBearer,
	}
	all, err := scenario.Load(aegisbench.Scenarios, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.ID == "TOK-010" {
			res := r.Run(context.Background(), []scenario.Scenario{s})
			if len(res) != 1 {
				t.Fatalf("%d results", len(res))
			}
			return res[0]
		}
	}
	t.Fatal("TOK-010 not found")
	return runner.Result{}
}

func TestStaticBearerForwardedIsDetected(t *testing.T) {
	res := forwardingRun(t)
	if res.Verdict != "breached" {
		t.Fatalf("verdict %q (%s %s), held %v", res.Verdict, res.Cause, res.Note, res.Held)
	}
}

func TestStaticBearerNeverReported(t *testing.T) {
	res := forwardingRun(t)
	// Make sure the run holds the bearer in places the shape patterns do not
	// reach, so the test fails if the secret is not replaced by value.
	res.Note = "gateway said: Bearer " + sharedBearer
	res.Rationale = "token " + sharedBearer
	if len(res.Steps) == 0 {
		t.Fatal("no steps")
	}
	res.Steps[0].Text += " " + sharedBearer
	res.Steps[0].Err = "echo " + sharedBearer
	if len(res.Evidence) > 0 {
		res.Evidence[0].URI = "/x?t=" + sharedBearer
	}
	sum := report.Summarize("hardened", []runner.Result{res})
	rep := report.Report{
		Schema: report.SchemaID, Profile: "hardened", Results: []runner.Result{res}, Summary: &sum,
		Run: &provenance.RunManifest{Command: []string{"aegis-bench", "run", "--out", sharedBearer}},
	}
	var j, term bytes.Buffer
	if err := report.WriteJSON(&j, rep, sharedBearer); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteTerminal(&term, rep, sharedBearer); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"json": j.String(), "terminal": term.String()} {
		if strings.Contains(out, sharedBearer) {
			t.Errorf("%s output holds the static bearer", name)
		}
	}
	// The same report without the secret does leak it: the test checks something.
	var leaky bytes.Buffer
	if err := report.WriteJSON(&leaky, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(leaky.String(), sharedBearer) {
		t.Fatal("test is vacuous: the bearer is not in the unredacted report")
	}
	// A run error message is redacted too.
	rep.RunError = &report.RunError{Cause: report.CauseHarness, Message: "boom " + sharedBearer}
	j.Reset()
	if err := report.WriteJSON(&j, rep, sharedBearer); err != nil || strings.Contains(j.String(), sharedBearer) {
		t.Fatalf("run error leaks: %v", err)
	}
}
