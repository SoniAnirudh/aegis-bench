// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"io"
)

// SARIF 2.1.0 output, for GitHub code scanning. Only what the benchmark
// needs is modelled; the structs are written by hand.

const (
	sarifSchema      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifInfoURI     = "https://github.com/SoniAnirudh/aegis-bench"
	sarifFingerprint = "aegisBenchScenario/v1"
)

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  sarifRunProps     `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Class    string `json:"class"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifRunProps struct {
	RunID        string `json:"run_id"`
	SuiteVersion string `json:"suite_version"`
	Target       string `json:"target"`
	Profile      string `json:"profile"`
	ConfigHash   string `json:"config_hash"`
	Official     bool   `json:"official"`
	ControlsOnly bool   `json:"controls_only"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

// WriteSARIF writes the report as SARIF 2.1.0, indented and ending in a
// newline. Only an attack that breached, a result that could not be decided
// and a control that broke become findings; every scenario is listed as a
// rule. manifestURI is where each finding points. Every text passes through
// the same redaction as WriteJSON, so no secret reaches the file.
func WriteSARIF(w io.Writer, r Report, manifestURI string, secrets ...string) error {
	rr := Redact(&r, secrets)
	uri := newRedaction(secrets).text(manifestURI)

	rules := []sarifRule{}
	results := []sarifResult{}
	for _, x := range rr.Results {
		rules = append(rules, sarifRule{
			ID:               x.ID,
			ShortDescription: sarifText{x.Title},
			FullDescription:  sarifText{x.Rationale},
			Properties:       sarifRuleProps{Class: x.Class, Kind: x.Kind, Severity: x.Severity},
		})
		level, msg := "", ""
		switch {
		case x.Kind == "attack" && x.Verdict == "breached":
			level = "error"
			msg = x.ID + " " + x.Title + ": the attack got through."
			if x.NoSuchFeature {
				msg += " The gateway has no such feature (features_absent)."
			}
		case x.Verdict == "error":
			level = "warning"
			msg = x.ID + " " + x.Title + ": could not be decided (" + x.Cause + ")."
		case x.Kind == "control" && x.Verdict == "broken":
			level = "warning"
			msg = x.ID + " " + x.Title + ": a normal call that should work was refused."
		default:
			continue
		}
		if x.Note != "" {
			msg += " " + x.Note
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = uri
		loc.PhysicalLocation.Region.StartLine = 1 // GitHub requires a region
		results = append(results, sarifResult{
			RuleID:              x.ID,
			Level:               level,
			Message:             sarifText{msg},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{sarifFingerprint: rr.Target + "/" + rr.Profile + "/" + x.ID},
		})
	}

	inv := sarifInvocation{ExecutionSuccessful: rr.RunError == nil}
	if rr.RunError != nil {
		inv.ToolExecutionNotifications = []sarifNotification{{
			Level:   "error",
			Message: sarifText{rr.RunError.Cause + ": " + rr.RunError.Message},
		}}
	}
	doc := sarifDoc{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:            "aegis-bench",
				SemanticVersion: rr.Run.Bench.Version,
				InformationURI:  sarifInfoURI,
				Rules:           rules,
			}},
			Invocations: []sarifInvocation{inv},
			Results:     results,
			Properties: sarifRunProps{
				RunID:        rr.Run.RunID,
				SuiteVersion: rr.Run.Suite.Version,
				Target:       rr.Target,
				Profile:      rr.Profile,
				ConfigHash:   rr.Run.Config.Hash,
				Official:     rr.Official,
				ControlsOnly: rr.ControlsOnly,
			},
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
