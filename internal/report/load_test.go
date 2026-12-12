// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/load"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
)

func ms(n float64) time.Duration { return time.Duration(n * float64(time.Millisecond)) }

func phase(p50, p99 float64) load.Phase {
	return load.Phase{Samples: 1000, Errors: 5, P50: ms(p50), P90: ms((p50 + p99) / 2), P99: ms(p99), Max: ms(p99 * 2),
		Throughput: 321.5, ErrorSample: "boom"}
}

func sampleLoad() load.Report {
	dockerVM := true
	gw := phase(3, 9)
	gw.CPU = &load.Usage{Mean: 40.5, Max: 88.25}
	gw.Memory = &load.Usage{Mean: 50 << 20, Max: 64 << 20}
	unavail := phase(2, 6)
	unavail.StatsUnavailable = "docker is not installed or not on PATH"
	return load.Report{
		Schema: load.SchemaID,
		Run: &provenance.RunManifest{RunID: "runload", Command: []string{"aegis-bench", "load"},
			Gateway: provenance.GatewayInfo{Name: "example-gateway", DisplayName: "Example Gateway"},
			Suite:   provenance.SuiteInfo{Version: "v1"},
			Config:  provenance.ConfigInfo{Profile: "hardened", Hash: "sha256:onhash"}},
		Target: "example-gateway", AddedP99Goal: 10 * time.Millisecond, Host: load.Host{CPU: "Fake CPU 9000", Cores: 10, MemoryBytes: 16 << 30, DockerOS: "Docker Desktop", DockerInVM: &dockerVM},
		Workload: "records.list, 2 tenants", Warmup: 10 * time.Second, Duration: 60 * time.Second,
		Profiles: []load.ProfileResult{
			{Profile: "hardened", WhatIsOn: "policy and rate limits on", Config: provenance.ConfigInfo{Profile: "hardened", Hash: "sha256:onhash"},
				Points: []load.Point{{Concurrency: 8, Direct: phase(1, 2), Gateway: gw, AddedP50: ms(2), AddedP99: ms(7)}}},
			{Profile: "load-off", WhatIsOn: "nothing on", Config: provenance.ConfigInfo{Profile: "load-off", Hash: "sha256:offhash"},
				Points: []load.Point{{Concurrency: 8, Direct: phase(1, 2), Gateway: unavail, AddedP50: ms(1), AddedP99: ms(4)}}},
		},
	}
}

func TestLoadRedacted(t *testing.T) {
	l := sampleLoad()
	l.Run.Command = []string{"aegis-bench", "load", "--token", jwt}
	l.Profiles[1].Points[0].Gateway.StatsUnavailable = "docker said Bearer " + jwt
	l.Profiles[0].Points[0].Gateway.ErrorSample = "HTTP 401: " + jwt
	l.Profiles[0].WhatIsOn = "token " + jwt
	l.Host.CPU = "cpu " + jwt

	var js, term, page bytes.Buffer
	if err := WriteLoadJSON(&js, l); err != nil {
		t.Fatal(err)
	}
	if err := WriteLoadTerminal(&term, l); err != nil {
		t.Fatal(err)
	}
	// the HTML needs a run report beside it only when there is one to show
	if err := WriteHTML(&page, nil, []load.Report{l}); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"json": js.String(), "terminal": term.String(), "html": page.String()} {
		if strings.Contains(out, jwt) || strings.Contains(out, "eyJhbGciOiJSUzI1NiJ9") {
			t.Errorf("%s carries the token:\n%s", name, out)
		}
		if !strings.Contains(out, "[redacted]") && name != "terminal" {
			t.Errorf("%s shows no redaction mark", name)
		}
	}
	if !strings.Contains(term.String(), "[redacted]") {
		t.Errorf("terminal: the reason lost its redaction mark")
	}
	// the input is unchanged
	if l.Run.Command[3] != jwt {
		t.Fatal("RedactLoad changed its input")
	}

	var empty bytes.Buffer
	if err := WriteLoadJSON(&empty, load.Report{Schema: load.SchemaID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), `"profiles": []`) {
		t.Fatalf("an empty load report must write \"profiles\": []:\n%s", empty.String())
	}
	var back load.Report
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Schema != load.SchemaID {
		t.Fatalf("round trip: %v", err)
	}
	// every Points list is [] too
	l2 := sampleLoad()
	l2.Profiles[0].Points = nil
	var b2 bytes.Buffer
	_ = WriteLoadJSON(&b2, l2)
	if !strings.Contains(b2.String(), `"points": []`) {
		t.Fatalf("points: null\n%s", b2.String())
	}
}

func TestWriteLoadTerminal(t *testing.T) {
	var b bytes.Buffer
	if err := WriteLoadTerminal(&b, sampleLoad()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Fake CPU 9000", "10 logical CPUs", "Docker in a VM: yes", "records.list, 2 tenants",
		"sha256:onhash", "sha256:offhash", "policy and rate limits on", "nothing on", "7.00 ms", "mean 40.5%, max 88.2%",
		"unavailable (docker is not installed"} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"total", "grade", "score"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("terminal shows %q", bad)
		}
	}
}

func TestGoalBesideAddedP99(t *testing.T) {
	var term, page bytes.Buffer
	l := sampleLoad()
	l.Profiles[0].Points[0].AddedP99 = ms(14) // not met: the target is printed all the same
	if err := WriteLoadTerminal(&term, l); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(&page, nil, []load.Report{l}); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"terminal": term.String(), "html": page.String()} {
		for _, want := range []string{"14.00 ms (target ≤ 10 ms)", "4.00 ms (target ≤ 10 ms)"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if name == "html" && !strings.Contains(visibleText(t, out), "+14.0 ms (goal ≤ 10 ms)") {
			t.Error("html: the plain table lacks the signed time with its goal")
		}
	}
	other := sampleLoad()
	other.Target = "passthrough"
	other.Run.Gateway.DisplayName, other.AddedP99Goal = "", 0
	var t2 bytes.Buffer
	_ = WriteLoadTerminal(&t2, other)
	if strings.Contains(t2.String(), "target") {
		t.Fatal("only a gateway with a goal has a target")
	}
	var h2 bytes.Buffer
	_ = WriteHTML(&h2, nil, []load.Report{other})
	if strings.Contains(h2.String(), "goal") || strings.Contains(h2.String(), "target ≤") {
		t.Fatal("only a gateway with a goal has a published goal")
	}
}

// TestLoadTerminalSanitizesErrorSample: the gateway's response body reaches
// the terminal with control characters escaped.
func TestLoadTerminalSanitizesErrorSample(t *testing.T) {
	l := sampleLoad()
	l.Profiles[0].Points[0].Gateway.ErrorSample = "HTTP 500: \x1b[31mred\x1b[0m\r\nnext"
	var term bytes.Buffer
	if err := WriteLoadTerminal(&term, l); err != nil {
		t.Fatal(err)
	}
	out := term.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\r") {
		t.Errorf("control characters reach the terminal: %q", out)
	}
	if !strings.Contains(out, `HTTP 500: \x1b[31mred`) {
		t.Errorf("error sample not shown escaped:\n%s", out)
	}
}

func TestLoadGoalComesFromReport(t *testing.T) {
	mk := func(p99 time.Duration, goal time.Duration, target, display string) string {
		l := sampleLoad()
		l.Target, l.AddedP99Goal = target, goal
		l.Run.Gateway.DisplayName = display
		l.Profiles = l.Profiles[:1]
		l.Profiles[0].Points[0].AddedP99 = p99
		var b bytes.Buffer
		if err := WriteHTML(&b, nil, []load.Report{l}); err != nil {
			t.Fatal(err)
		}
		return flat(t, b.String())
	}
	if got := mk(ms(7), 10*time.Millisecond, "example-gateway", "Example Gateway"); !strings.Contains(got, "Example Gateway's goal is 10 ms or less, and it met it.") {
		t.Errorf("met: no goal sentence")
	}
	if got := mk(ms(12), 10*time.Millisecond, "example-gateway", "Example Gateway"); !strings.Contains(got, "Example Gateway's goal is 10 ms or less, and it missed it.") {
		t.Errorf("missed: no goal sentence")
	}
	if got := mk(ms(7), 0, "example-gateway", ""); strings.Contains(got, "goal") {
		t.Errorf("no goal set, yet the page talks of a goal")
	}
}

// TestOldLoadReportRendersWithoutGoal: a load report written before the goal
// and display name existed still renders, with no goal and no invented name.
func TestOldLoadReportRendersWithoutGoal(t *testing.T) {
	l := sampleLoad()
	l.Target, l.AddedP99Goal = "example-gateway", 0
	l.Run.Gateway = provenance.GatewayInfo{Name: "example-gateway"}
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("added_p99_goal_ns")) || bytes.Contains(raw, []byte("display_name")) {
		t.Fatalf("zero goal or name should be left out of the JSON: %s", raw)
	}
	var old load.Report
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteHTML(&b, nil, []load.Report{old}); err != nil {
		t.Fatal(err)
	}
	text := flat(t, b.String())
	if strings.Contains(text, "Example Gateway") || strings.Contains(text, "goal") {
		t.Error("an old report invents a name or a goal")
	}
}
