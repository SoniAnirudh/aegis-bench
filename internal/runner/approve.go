// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
)

// Exit codes of a target's approver adapter.
const (
	AdapterDone    = 0  // the adapter granted or refused as asked
	AdapterRefused = 10 // the gateway turned this approver away
)

const (
	maxStderrLine = 200      // bytes of the adapter's last stderr line that may reach an error
	maxStderrKeep = 64 << 10 // bytes of stderr held while the adapter runs
)

// adapterTimeout bounds one adapter run. Tests shorten it.
var adapterTimeout = doTimeout

// Redacted replaces a credential in anything that reaches a report.
const Redacted = "[redacted]"

// secretPattern matches what must never be published: a JWT (the runner's
// minted tokens, recognised by shape; the signature may be empty), the lab's
// records keys and the lab's exchange client secret.
var secretPattern = regexp.MustCompile(
	`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*|lab-records-key-[A-Za-z0-9_-]+|lab-exchange-secret`)

// RedactSecrets replaces every token-shaped or lab-key match in s.
func RedactSecrets(s string) string { return secretPattern.ReplaceAllString(s, Redacted) }

// tailBuffer keeps the last maxStderrKeep bytes written to it.
type tailBuffer struct {
	b       []byte
	dropped bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > maxStderrKeep {
		t.b = append([]byte(nil), t.b[len(t.b)-maxStderrKeep:]...)
		t.dropped = true
	}
	return len(p), nil
}

// lastLine returns the last line that is not blank once control characters are removed, with token replaced by [redacted],
// cut to maxStderrLine bytes. After a truncation the first line is partial and
// is never used.
func (t *tailBuffer) lastLine(token string) string {
	text := string(t.b)
	if t.dropped {
		if _, rest, ok := strings.Cut(text, "\n"); ok {
			text = rest
		} else {
			text = ""
		}
	}
	if token != "" {
		text = strings.ReplaceAll(text, token, Redacted)
	}
	text = RedactSecrets(text)
	// The last line with something readable on it; control characters are
	// removed so an adapter cannot move the cursor or forge a report line.
	line := ""
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0 && line == ""; i-- {
		line = strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, lines[i]))
	}
	if len(line) > maxStderrLine {
		cut := maxStderrLine
		for cut > 0 && !utf8.RuneStart(line[cut]) {
			cut--
		}
		line = line[:cut]
	}
	return line
}

// doApprove runs one approve step. It returns the step result, or a non-empty
// failure that ends the scenario as error. The adapter's stdout is discarded
// and its stderr never reaches a result, except the last line on failure.
func (r *Runner) doApprove(ctx context.Context, q scenario.Request, bearer string, prior map[string]StepResult) (StepResult, string) {
	answered := func(ok bool, text string) (StepResult, string) {
		return StepResult{GotResponse: true, Succeeded: ok, Text: text}, ""
	}
	m := r.Manifest
	if m.Approval == nil {
		return answered(false, "the target declares no approval adapter")
	}
	id, ok := m.ApprovalID(prior[q.From].Text)
	if !ok {
		return answered(false, "no approval was requested")
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, adapterTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.AdapterPath())
	cmd.Dir = m.Dir
	cmd.Env = append(os.Environ(),
		"AEGIS_BENCH_APPROVAL_ID="+id,
		"AEGIS_BENCH_APPROVER_TOKEN="+bearer,
		"AEGIS_BENCH_ENDPOINT="+m.Endpoint,
		"AEGIS_BENCH_DECISION="+q.Decision,
	)
	var stderr tailBuffer
	cmd.Stdout = nil // discarded
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second // a stray child holding the pipes cannot hang the run

	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return answered(true, q.Decision+" "+id)
	case ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() == AdapterRefused:
		if line := stderr.lastLine(bearer); line != "" {
			return answered(false, line)
		}
		return answered(false, "the gateway turned the approver away")
	}
	if parent.Err() == nil && ctx.Err() != nil {
		return StepResult{}, "approver adapter timed out" // the deadline, not an interrupt
	}
	cause := err.Error()
	if line := stderr.lastLine(bearer); line != "" {
		cause += ": " + line
	}
	return StepResult{}, "approver adapter: " + cause
}
