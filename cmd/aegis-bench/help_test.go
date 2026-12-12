// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestSubcommandHelp: -h and --help print the subcommand's usage and every
// flag with its help string to stdout and exit 0.
func TestSubcommandHelp(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"run"}, []string{"usage: aegis-bench run", "--target", "target directory", "--official", "--sarif"}},
		{[]string{"load"}, []string{"usage: aegis-bench load", "--concurrency", "concurrency levels", "--duration"}},
		{[]string{"report"}, []string{"usage: aegis-bench report", "--html", "write one HTML page"}},
		{[]string{"config-hash"}, []string{"usage: aegis-bench config-hash", "--target", "--profile"}},
		{[]string{"lab", "serve"}, []string{"usage: aegis-bench lab serve", "--issuer", "issuer URL"}},
	} {
		for _, h := range []string{"-h", "--help"} {
			args := append(append([]string{}, c.args...), h)
			var out, errb bytes.Buffer
			code := run(args, &out, &errb, nil)
			if code != 0 {
				t.Errorf("%v: exit %d, want 0 (stderr %q)", args, code, errb.String())
			}
			if errb.Len() != 0 {
				t.Errorf("%v: stderr %q, want empty", args, errb.String())
			}
			for _, w := range c.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("%v: stdout lacks %q:\n%s", args, w, out.String())
				}
			}
		}
	}
}

func TestLabSubcommandsHelp(t *testing.T) {
	for _, sub := range []string{"up", "down", "health"} {
		var out, errb bytes.Buffer
		if code := run([]string{"lab", sub, "--help"}, &out, &errb, nil); code != 0 {
			t.Errorf("lab %s --help: exit %d (stderr %q)", sub, code, errb.String())
		}
		if !strings.Contains(out.String(), "usage: aegis-bench lab "+sub) {
			t.Errorf("lab %s --help: stdout %q", sub, out.String())
		}
	}
}

func TestLabHelp(t *testing.T) {
	for _, h := range []string{"-h", "--help"} {
		var out, errb bytes.Buffer
		if code := run([]string{"lab", h}, &out, &errb, nil); code != 0 {
			t.Errorf("lab %s: exit %d (stderr %q)", h, code, errb.String())
		}
		for _, w := range []string{"up", "down", "serve", "health"} {
			if !strings.Contains(out.String(), "  "+w+" ") {
				t.Errorf("lab %s: stdout lacks %q:\n%s", h, w, out.String())
			}
		}
	}
}

// TestBadFlagPointsToHelp: other flag errors keep exit 3 and name the help.
func TestBadFlagPointsToHelp(t *testing.T) {
	for _, cmd := range []string{"run", "load", "report", "config-hash"} {
		var out, errb bytes.Buffer
		code := run([]string{cmd, "--nope"}, &out, &errb, nil)
		if code != 3 {
			t.Errorf("%s --nope: exit %d, want 3", cmd, code)
		}
		if !strings.Contains(errb.String(), "aegis-bench "+cmd+" --help") {
			t.Errorf("%s --nope: stderr %q does not point to --help", cmd, errb.String())
		}
	}
}

// TestNoArgumentsPrintsUsage: no command prints the top-level usage to stdout,
// a one-line error to stderr, and exits 3 (as before).
func TestNoArgumentsPrintsUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb, nil); code != 3 {
		t.Errorf("exit %d, want 3", code)
	}
	if !strings.Contains(out.String(), "usage: aegis-bench <command>") || !strings.Contains(out.String(), "config-hash") {
		t.Errorf("stdout lacks the usage text:\n%s", out.String())
	}
}
