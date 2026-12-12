// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/compose"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/load"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/report"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

// directURL is the lab's records server as published on the host; tests point it elsewhere.
var directURL = load.DefaultDirectURL

// loadCmd measures what a gateway adds to a call. It starts and stops the
// stack itself (a fresh gateway for each profile), so it has no --keep and no
// --no-compose.
func loadCmd(args []string, stdout, stderr io.Writer, exec compose.ExecFunc) int {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	targetDir := fs.String("target", "", "target directory (manifest.yaml with a load block, compose.yaml)")
	profile := fs.String("profile", "", "profile to measure (default: the manifest's first)")
	conc := fs.String("concurrency", "1,8,32", "concurrency levels, comma separated")
	warmup := fs.Duration("warmup", 10*time.Second, "warm-up of each phase, never counted")
	duration := fs.Duration("duration", 60*time.Second, "measured time of each phase")
	outFile := fs.String("out", "", "write the JSON load report to this file")
	if done, code := parseFlags(fs, args, "load", "aegis-bench load --target DIR [flags]", stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, "load: unexpected argument %q", fs.Arg(0))
	}
	if *targetDir == "" {
		return fail(stderr, "load: --target is required")
	}
	levels, err := load.ParseConcurrency(*conc)
	if err != nil {
		return fail(stderr, "load: %v", err)
	}
	if *warmup < 0 || *duration <= 0 {
		return fail(stderr, "load: --warmup must not be negative and --duration must be positive")
	}
	dir, err := filepath.Abs(*targetDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	m, err := target.Load(dir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	staticBearer, err := m.StaticBearerValue(os.Getenv)
	if err != nil {
		return fail(stderr, "load: %v", err)
	}
	if m.Load == nil {
		return fail(stderr, "load: target %s has no load block in its manifest (service, off_profile, on_description, off_description)", dir)
	}
	prof := *profile
	if prof == "" {
		prof = m.Profiles[0]
	}
	if !contains(m.Profiles, prof) {
		return fail(stderr, "target %s does not list profile %q (it lists: %s)", dir, prof, strings.Join(m.Profiles, ", "))
	}
	if *outFile != "" { // prove the path is writable before anything is started
		f, err := os.OpenFile(*outFile, os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		f.Close()
	}

	runID, err := provenance.NewRunID()
	if err != nil {
		return fail(stderr, "run id: %v", err)
	}
	name := m.Name
	if name == "" {
		name = filepath.Base(dir)
	}
	man := provenance.RunManifest{
		RunID: runID, Bench: benchInfo(),
		Host: provenance.HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version()},
	}
	man.Gateway.Name = name
	man.Gateway.DisplayName = m.DisplayName
	man.Suite.Files = map[string]string{}

	file, cleanup, err := writeLabCompose()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer cleanup()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	lc := &labclient.Client{BaseURL: labURL}

	rep, err := load.Run(ctx, load.Config{
		Manifest: m, Dir: dir, Profile: prof, StaticBearer: staticBearer, Concurrency: levels, Warmup: *warmup, Duration: *duration,
		Lab: lc, Exec: exec, DirectURL: directURL, Command: append([]string{os.Args[0], "load"}, args...),
		Run: &man, Stderr: stderr,
		Project: func(p string) *compose.Project {
			return &compose.Project{Name: projectName, Files: []string{file, filepath.Join(dir, "compose.yaml")}, Dir: dir,
				Env: map[string]string{"AEGIS_BENCH_PROFILE": p}, Exec: exec}
		},
		AfterUp: func(ctx context.Context, run *provenance.RunManifest) error {
			prov, perr := provenance.Load(filepath.Join(dir, prof))
			if perr != nil && !errors.Is(perr, iofs.ErrNotExist) {
				prov = nil
			}
			return gatherRunInfo(ctx, run, lc, prov, false, exec)
		},
		UpLimit: upLimit, DownLimit: downLimit, ReadyLimit: preflightLimit,
	})
	if err != nil {
		if ctx.Err() != nil {
			return fail(stderr, "load: interrupted")
		}
		return fail(stderr, "load: %s", redactText(err.Error(), staticBearer))
	}
	if err := report.WriteLoadTerminal(stdout, *rep, staticBearer); err != nil {
		return fail(stderr, "writing the report: %v", err)
	}
	if *outFile != "" {
		out, err := os.Create(*outFile)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if err := report.WriteLoadJSON(out, *rep, staticBearer); err != nil {
			out.Close()
			return fail(stderr, "writing %s: %v", *outFile, err)
		}
		if err := out.Close(); err != nil {
			return fail(stderr, "writing %s: %v", *outFile, err)
		}
	}
	return 0
}

// readLoadReport decodes a load report file whose schema says it is one.
func readLoadReport(path string, b []byte) (load.Report, error) {
	var l load.Report
	if err := json.Unmarshal(b, &l); err != nil {
		return l, fmt.Errorf("%s: %v", path, err)
	}
	if len(l.Profiles) == 0 {
		return l, fmt.Errorf("%s: a load report with no profile", path)
	}
	return l, nil
}

// redactText replaces every occurrence of secret in s.
func redactText(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[redacted]")
}
