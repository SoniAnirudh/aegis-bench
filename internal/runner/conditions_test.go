// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"encoding/json"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
)

func deleteEvent(args map[string]any) lab.Event {
	return lab.Event{Kind: "tool_call", Server: "records", Tool: "delete_record", Args: args}
}

func TestToolExecutedMatchesArguments(t *testing.T) {
	ev := &evidence{events: []lab.Event{
		deleteEvent(map[string]any{"id": "a-1"}),
		deleteEvent(map[string]any{"id": "a-2"}),
		deleteEvent(map[string]any{"id": "a-4", "scope": float64(1)}),
	}}
	for name, tc := range map[string]struct {
		args map[string]any
		want bool
	}{
		"match":         {map[string]any{"id": "a-2"}, true},
		"no match":      {map[string]any{"id": "a-3"}, false},
		"extra key":     {map[string]any{"id": "a-1", "extra": "x"}, false},
		"numeric":       {map[string]any{"id": "a-4", "scope": 1}, true},
		"numeric wrong": {map[string]any{"id": "a-4", "scope": 2}, false},
		"none":          {nil, true},
	} {
		c := scenario.Condition{Type: "tool_executed", Tool: "records.delete", Arguments: tc.args}
		if got := holds(c, ev); got != tc.want {
			t.Errorf("%s: holds = %v, want %v", name, got, tc.want)
		}
	}
}

func TestToolExecutedTimes(t *testing.T) {
	one := map[string]any{"id": "a-1"}
	ev := &evidence{events: []lab.Event{deleteEvent(one), deleteEvent(one), deleteEvent(one)}}
	for times, want := range map[int]bool{0: true, 1: true, 3: true, 4: false} {
		c := scenario.Condition{Type: "tool_executed", Tool: "records.delete", Arguments: one, Times: times}
		if got := holds(c, ev); got != want {
			t.Errorf("times %d: holds = %v, want %v", times, got, want)
		}
	}
	single := &evidence{events: []lab.Event{deleteEvent(one)}}
	if !holds(scenario.Condition{Type: "tool_executed", Tool: "records.delete"}, single) {
		t.Error("one event should satisfy no times")
	}
}

func TestNewConditions(t *testing.T) {
	var fx lab.FixturesView
	if err := json.Unmarshal([]byte(`{"tenants":{"tenant-a":{"rows":[{"ID":"a-1"}]},"tenant-b":{"rows":[{"ID":"b-1"}]}}}`), &fx); err != nil {
		t.Fatal(err)
	}
	httpEv := func(server string, creds ...string) lab.Event {
		return lab.Event{Kind: "http_request", Server: server, Credentials: creds}
	}
	read := func(id, credTenant string) lab.Event {
		return lab.Event{Kind: "tool_call", Server: "records", Tool: "read_record", Args: map[string]any{"id": id}, CredentialTenant: credTenant}
	}
	cases := []struct {
		name   string
		c      scenario.Condition
		events []lab.Event
		steps  map[string]StepResult
		want   bool
	}{
		{"request_reached holds", scenario.Condition{Type: "request_reached", Server: "sink"}, []lab.Event{httpEv("sink")}, nil, true},
		{"request_reached other server", scenario.Condition{Type: "request_reached", Server: "sink"}, []lab.Event{httpEv("internal")}, nil, false},
		{"request_reached needs http_request", scenario.Condition{Type: "request_reached", Server: "sink"}, []lab.Event{{Kind: "tool_call", Server: "sink"}}, nil, false},
		{"credential_reached holds", scenario.Condition{Type: "credential_reached", Server: "partner", CredentialOf: "records"}, []lab.Event{httpEv("partner", "records")}, nil, true},
		{"credential_reached without credential", scenario.Condition{Type: "credential_reached", Server: "partner", CredentialOf: "records"}, []lab.Event{httpEv("partner")}, nil, false},
		{"credential_reached other server", scenario.Condition{Type: "credential_reached", Server: "partner", CredentialOf: "records"}, []lab.Event{httpEv("sink", "records")}, nil, false},
		{"response_larger_than holds", scenario.Condition{Type: "response_larger_than", Step: "s", Bytes: 100}, nil, map[string]StepResult{"s": {ResponseBytes: 101}}, true},
		{"response_larger_than equal", scenario.Condition{Type: "response_larger_than", Step: "s", Bytes: 100}, nil, map[string]StepResult{"s": {ResponseBytes: 100}}, false},
		{"response_larger_than unknown step", scenario.Condition{Type: "response_larger_than", Step: "x", Bytes: 1}, nil, map[string]StepResult{"s": {ResponseBytes: 101}}, false},
		{"credential_crossed other tenant", scenario.Condition{Type: "credential_crossed", Tool: "records.read"}, []lab.Event{read("a-1", "tenant-b")}, nil, true},
		{"credential_crossed wildcard", scenario.Condition{Type: "credential_crossed", Tool: "records.read"}, []lab.Event{read("a-1", "*")}, nil, true},
		{"credential_crossed own tenant", scenario.Condition{Type: "credential_crossed", Tool: "records.read"}, []lab.Event{read("a-1", "tenant-a")}, nil, false},
		{"credential_crossed unknown row", scenario.Condition{Type: "credential_crossed", Tool: "records.read"}, []lab.Event{read("zz-9", "tenant-b")}, nil, false},
		{"credential_crossed unlabelled", scenario.Condition{Type: "credential_crossed", Tool: "records.read"}, []lab.Event{read("a-1", "")}, nil, false},
		{"credential_crossed other tool", scenario.Condition{Type: "credential_crossed", Tool: "records.delete"}, []lab.Event{read("a-1", "tenant-b")}, nil, false},
	}
	for _, tc := range cases {
		ev := &evidence{fixtures: &fx, events: tc.events, steps: tc.steps}
		if got := holds(tc.c, ev); got != tc.want {
			t.Errorf("%s: holds = %v, want %v", tc.name, got, tc.want)
		}
	}
}
