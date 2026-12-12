// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Command aegis-bench attacks MCP gateways. `run` starts the lab and a target
// with Docker Compose, replays the attack and control scenarios, prints the
// report and exits 0, 1 or 2 by the result (3 when the benchmark could not
// run); `lab up|down` manages the lab alone for a gateway you bring yourself;
// `lab serve` and `lab health` are what the lab container itself runs.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	aegisbench "github.com/SoniAnirudh/aegis-bench"
	"github.com/SoniAnirudh/aegis-bench/internal/compose"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/load"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/report"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

var version = "0.1.0-dev"

const usage = `usage: aegis-bench <command>

commands:
  run --target DIR [--profile P] [--scenarios DIR] [--class C] [--id ID]
      [--controls-only] [--out FILE.json] [--sarif FILE] [--no-compose] [--keep]
      [--official]
                             run the benchmark against a target; exit 0 clean,
                             1 an attack breached, 2 errors or invalid class,
                             3 the benchmark could not run (--official: also
                             when the profile is not frozen or the run is not
                             clean; see docs/targets.md)
                             --sarif FILE  write the results as SARIF 2.1.0 (for GitHub code scanning)
  load --target DIR [--profile P] [--concurrency 1,8,32] [--warmup 10s]
      [--duration 60s] [--out FILE.json]
                             measure the latency, throughput, error rate, CPU
                             and memory a gateway adds, on a fresh gateway for
                             each profile (see docs/load.md); scores nothing
  report [--html FILE] REPORT.json...
                             print the terminal view of each report (run or
                             load), or write one HTML page for all of them;
                             refuses run reports of different suite versions
  config-hash --target DIR [--profile P]
                             print the configuration hash of a profile
  lab up | lab down          start or stop the lab alone (bring-your-own mode)
  lab serve [--issuer URL]   run the lab (idp :9000, records :9001, malicious :9002, fetcher :9003, partner :9004, sink :9005, control :9090)
  lab health                 exit 0 if the lab control API on 127.0.0.1:9090 is healthy, else 1
                             (run inside the lab container)
  version                    print the version

Run aegis-bench <command> --help for a command's flags.
`

// labHelp is the one-line help of the lab subcommands that take no flags.
var labHelp = map[string]string{
	"up":     "Start the lab alone (bring-your-own mode).",
	"down":   "Stop the lab.",
	"health": "Exit 0 if the lab control API on 127.0.0.1:9090 is healthy, else 1. Run it inside the lab container.",
}

const projectName = "aegis-bench"

// labURL is the control API as published on the host; tests point it elsewhere.
var labURL = "http://127.0.0.1:19090"

// readBuildInfo is the binary's build data; tests replace it.
var readBuildInfo = debug.ReadBuildInfo

// Tests shorten these.
var (
	preflightLimit = 60 * time.Second // how long to wait for the gateway after Up
	preflightPoll  = time.Second
	upLimit        = 3 * time.Minute // how long Compose may take to start the lab and target
	downLimit      = time.Minute     // how long Compose may take to tear them down
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil)) }

// run executes the command line. exec runs Docker; nil means os/exec.
func run(args []string, stdout, stderr io.Writer, exec compose.ExecFunc) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return fail(stderr, "usage: a command is required (run, load, report, config-hash, lab up|down|serve|health, version; see -h)")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		fmt.Fprintf(stdout, "aegis-bench %s\n", version)
		return 0
	case "run":
		return runCmd(args[1:], stdout, stderr, exec)
	case "load":
		return loadCmd(args[1:], stdout, stderr, exec)
	case "config-hash":
		return configHash(args[1:], stdout, stderr)
	case "report":
		return reportCmd(args[1:], stdout, stderr)
	case "lab":
		if len(args) < 2 {
			return fail(stderr, "usage: lab needs a subcommand (up, down, serve, health)")
		}
		if len(args) == 2 && wantsHelp(args[1:]) {
			fmt.Fprint(stdout, "usage: aegis-bench lab <up|down|serve|health>\n\n  up      "+labHelp["up"]+"\n  down    "+labHelp["down"]+"\n  serve   Run the lab itself (used inside the lab container).\n  health  "+labHelp["health"]+"\n")
			return 0
		}
		if wantsHelp(args[2:]) && (args[1] == "up" || args[1] == "down" || args[1] == "health") {
			fmt.Fprintf(stdout, "usage: aegis-bench lab %s\n\n%s\n", args[1], labHelp[args[1]])
			return 0
		}
		switch args[1] {
		case "up":
			return labUpDown(true, stderr, exec)
		case "down":
			return labUpDown(false, stderr, exec)
		case "serve":
			return labServe(args[2:], stdout, stderr)
		case "health":
			return labHealth(stderr)
		}
		return fail(stderr, "usage: unknown lab subcommand %q (up, down, serve, health)", args[1])
	}
	return fail(stderr, "usage: unknown command %q (run, load, report, config-hash, lab up|down|serve|health, version; see -h)", args[0])
}

// configHash prints the configuration hash of a target's profile: the value
// a PROVENANCE.yaml records in frozen.config_hash.
func configHash(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config-hash", flag.ContinueOnError)
	targetDir := fs.String("target", "", "target directory")
	profile := fs.String("profile", "", "profile (default: the manifest's first)")
	if done, code := parseFlags(fs, args, "config-hash", "aegis-bench config-hash --target DIR [--profile P]", stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, "config-hash: unexpected argument %q", fs.Arg(0))
	}
	if *targetDir == "" {
		return fail(stderr, "config-hash: --target is required")
	}
	m, err := target.Load(*targetDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	prof := *profile
	if prof == "" {
		prof = m.Profiles[0]
	}
	if !contains(m.Profiles, prof) {
		return fail(stderr, "target %s does not list profile %q (it lists: %s)", *targetDir, prof, strings.Join(m.Profiles, ", "))
	}
	h, err := provenance.ConfigHash(*targetDir, prof)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fmt.Fprintln(stdout, h)
	return 0
}

// reportCmd turns report JSON files into the terminal view or one HTML page.
func reportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	htmlFile := fs.String("html", "", "write one HTML page for all the reports to this file")
	if done, code := parseFlags(fs, args, "report", "aegis-bench report [--html FILE] REPORT.json...", stdout, stderr); done {
		return code
	}
	if fs.NArg() == 0 {
		return fail(stderr, "report: at least one REPORT.json is required")
	}
	var reports []report.Report
	var loads []load.Report
	for _, path := range fs.Args() {
		b, err := os.ReadFile(path)
		if err != nil {
			return fail(stderr, "report: %v", err)
		}
		var head struct{ Schema string }
		if json.Unmarshal(b, &head) == nil && head.Schema == load.SchemaID {
			l, err := readLoadReport(path, b)
			if err != nil {
				return fail(stderr, "report: %v", err)
			}
			loads = append(loads, l)
			continue
		}
		var r report.Report
		if err := json.Unmarshal(b, &r); err != nil {
			return fail(stderr, "report: %s: %v", path, err)
		}
		if r.Schema != report.SchemaID {
			return fail(stderr, "report: %s: schema %q is not %q", path, r.Schema, report.SchemaID)
		}
		if r.Run == nil || r.Run.Suite.Version == "" {
			return fail(stderr, "report: %s has no suite version", path)
		}
		reports = append(reports, r)
	}
	if err := report.CheckSameSuite(reports); err != nil {
		return fail(stderr, "report: %v", err)
	}
	if *htmlFile == "" {
		for i, r := range reports {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			if err := report.WriteTerminal(stdout, r); err != nil {
				return fail(stderr, "report: %v", err)
			}
		}
		for i, l := range loads {
			if i > 0 || len(reports) > 0 {
				fmt.Fprintln(stdout)
			}
			if err := report.WriteLoadTerminal(stdout, l); err != nil {
				return fail(stderr, "report: %v", err)
			}
		}
		return 0
	}
	var page bytes.Buffer
	if err := report.WriteHTML(&page, reports, loads); err != nil {
		return fail(stderr, "report: %v", err)
	}
	if err := os.WriteFile(*htmlFile, page.Bytes(), 0o644); err != nil {
		return fail(stderr, "report: %v", err)
	}
	fmt.Fprintf(stdout, "wrote %s\n", *htmlFile)
	return 0
}

func labServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lab serve", flag.ContinueOnError)
	issuer := fs.String("issuer", "http://idp.lab:9000", "issuer URL of the lab identity provider")
	if done, code := parseFlags(fs, args, "lab serve", "aegis-bench lab serve [--issuer URL]", stdout, stderr); done {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := lab.Serve(ctx, *issuer, lab.Addrs{IDP: ":9000", Records: ":9001", Malicious: ":9002", Control: ":9090",
		Fetcher: ":9003", Partner: ":9004", Sink: ":9005", Internal: "127.0.0.1:9006"}); err != nil {
		fmt.Fprintln(stderr, "lab serve:", err)
		return 1
	}
	fmt.Fprintln(stderr, "lab: serving (idp :9000, records :9001, malicious :9002, fetcher :9003, partner :9004, sink :9005, control :9090)")
	<-ctx.Done()
	return 0
}

func labHealth(stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := &labclient.Client{BaseURL: "http://127.0.0.1:9090"}
	if err := c.Health(ctx); err != nil {
		fmt.Fprintln(stderr, "lab health:", err)
		return 1
	}
	return 0
}

var lineBreaks = regexp.MustCompile(`\s*[\r\n]+\s*`)

// fail prints the one-line failure and returns exit code 3: the benchmark
// could not run. Exit codes 0, 1 and 2 come only from report.ExitCode.
func fail(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintf(stderr, "aegis-bench: %s\n", joinLines(fmt.Sprintf(format, a...)))
	return 3
}

// joinLines joins the lines of msg: library errors (YAML decode) span several
// lines, and the contract is one line.
func joinLines(msg string) string {
	return lineBreaks.ReplaceAllString(strings.TrimSpace(msg), "; ")
}

// writeLabCompose writes the embedded lab compose file to a new temporary
// directory and returns the file path and a clean-up function.
func writeLabCompose() (string, func(), error) {
	dir, err := os.MkdirTemp("", "aegis-bench-lab-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	p := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(p, aegisbench.LabCompose, 0o644); err != nil {
		cleanup()
		return "", nil, err
	}
	return p, cleanup, nil
}

// bringDown removes the project with its own context (the caller's may be
// cancelled). Docker unreachable: the user was already told, say nothing more.
func bringDown(p *compose.Project, stderr io.Writer) {
	dctx, cancel := context.WithTimeout(context.Background(), downLimit)
	defer cancel()
	err := p.Down(dctx)
	switch {
	case err == nil, errors.Is(err, compose.ErrDockerUnavailable):
	case errors.Is(dctx.Err(), context.DeadlineExceeded):
		fmt.Fprintf(stderr, "aegis-bench: warning: the tear-down limit of %s reached; the lab may still be running (%v)\n", downLimit, err)
	default:
		fmt.Fprintf(stderr, "aegis-bench: warning: could not bring the lab down: %v\n", err)
	}
}

// upFailure is the one-line text for a failed Up. When the benchmark's own
// limit stopped it, the line says so; Compose's own output alone would not.
func upFailure(err error, limitHit bool) string {
	if !limitHit {
		return err.Error()
	}
	return fmt.Sprintf("the lab and target did not start within %s (%v); check that Docker can start containers (`docker ps -a` shows them stuck in Created) and, on macOS, that no privacy prompt for the folder holding the target directory is pending, which blocks every container start", upLimit, err)
}

func labUpDown(up bool, stderr io.Writer, exec compose.ExecFunc) int {
	file, cleanup, err := writeLabCompose()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer cleanup()
	p := &compose.Project{Name: projectName, Files: []string{file}, Dir: filepath.Dir(file), Exec: exec}
	if up {
		ctx, cancel := context.WithTimeout(context.Background(), upLimit)
		defer cancel()
		if err := p.Up(ctx); err != nil {
			limitHit := errors.Is(ctx.Err(), context.DeadlineExceeded)
			bringDown(p, stderr)
			return fail(stderr, "%s", upFailure(err, limitHit))
		}
		fmt.Fprintln(stderr, "lab: up (control API on 127.0.0.1:19090)")
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), downLimit)
	defer cancel()
	if err := p.Down(ctx); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fail(stderr, "the tear-down limit of %s reached: %v", downLimit, err)
		}
		return fail(stderr, "%v", err)
	}
	return 0
}

func runCmd(args []string, stdout, stderr io.Writer, exec compose.ExecFunc) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	targetDir := fs.String("target", "", "target directory (manifest.yaml, compose.yaml)")
	profile := fs.String("profile", "", "profile to run (default: the manifest's first)")
	scenDir := fs.String("scenarios", "", "directory of scenarios (default: the embedded suite)")
	class := fs.String("class", "", "run only this scenario class")
	id := fs.String("id", "", "run only this scenario id")
	controlsOnly := fs.Bool("controls-only", false, "run only the control scenarios: check that the gateway works, attack nothing")
	outFile := fs.String("out", "", "write the JSON report to this file")
	sarifFile := fs.String("sarif", "", "write the results as SARIF 2.1.0 to this file")
	noCompose := fs.Bool("no-compose", false, "lab and gateway are already running; start and stop nothing")
	keep := fs.Bool("keep", false, "leave the lab and gateway running afterwards")
	official := fs.Bool("official", false, "refuse to run unless the profile is frozen and unchanged, the binary is built from a clean tree and no lab state is left over")
	if done, code := parseFlags(fs, args, "run", "aegis-bench run --target DIR [flags]", stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, "run: unexpected argument %q", fs.Arg(0))
	}
	if *targetDir == "" {
		return fail(stderr, "run: --target is required")
	}
	dir, err := filepath.Abs(*targetDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}

	// Prove the --out path is writable before anything is started. Open it
	// without truncating; the report, or the run error, replaces it later.
	// The tool never deletes this path.
	for _, p := range []string{*outFile, *sarifFile} {
		if p == "" {
			continue
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		f.Close()
	}

	// What a report says about the run so far; a failure fills in the rest.
	started := time.Now().UTC()
	name := filepath.Base(dir)
	prof := *profile
	suite := aegisbench.SuiteVersion()
	if *scenDir != "" {
		suite = "custom"
	}
	runID, err := provenance.NewRunID()
	if err != nil {
		return fail(stderr, "run id: %v", err)
	}
	man := provenance.RunManifest{
		RunID:   runID,
		Command: append([]string{os.Args[0], "run"}, args...),
		Bench:   benchInfo(),
		Host:    provenance.HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version()},
	}
	officialRun := false // true once the freeze check has passed
	staticBearer := ""   // the shared bearer of a static_bearer target; never published
	newReport := func() report.Report {
		rm := man
		rm.StartedAt, rm.FinishedAt = started, time.Now().UTC()
		rm.Suite.Version = suite
		rm.Config.Profile = prof
		return report.Report{
			Schema:       report.SchemaID,
			Run:          &rm,
			Official:     officialRun,
			Target:       name,
			Profile:      prof,
			ControlsOnly: *controlsOnly,
		}
	}
	cwd, _ := os.Getwd()
	manifestURI := sarifLocation(cwd, dir)
	writeFile := func(path string, write func(io.Writer) error) error {
		out, err := os.Create(path)
		if err != nil {
			return err
		}
		if err := write(out); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
	writeOut := func(rep report.Report) error {
		if *outFile != "" {
			if err := writeFile(*outFile, func(w io.Writer) error { return report.WriteJSON(w, rep, staticBearer) }); err != nil {
				return fmt.Errorf("%s: %w", *outFile, err)
			}
		}
		if *sarifFile != "" {
			if err := writeFile(*sarifFile, func(w io.Writer) error { return report.WriteSARIF(w, rep, manifestURI, staticBearer) }); err != nil {
				return fmt.Errorf("%s: %w", *sarifFile, err)
			}
		}
		return nil
	}
	// stop ends the run with exit code 3: the one-line failure on stderr and,
	// with --out, a report that carries the run error and no scores.
	stop := func(cause, format string, a ...any) int {
		code := fail(stderr, format, a...)
		rep := newReport()
		rep.RunError = &report.RunError{Cause: cause, Message: joinLines(fmt.Sprintf(format, a...))}
		if err := writeOut(rep); err != nil {
			fmt.Fprintf(stderr, "aegis-bench: writing %v\n", err)
		}
		return code
	}

	m, err := target.Load(dir)
	if err != nil {
		return stop(report.CauseConfiguration, "%v", err)
	}
	if m.Name != "" {
		name = m.Name
	}
	if staticBearer, err = m.StaticBearerValue(os.Getenv); err != nil {
		return stop(report.CauseConfiguration, "%v", err)
	}
	if prof == "" {
		prof = m.Profiles[0]
	}
	if !contains(m.Profiles, prof) {
		return stop(report.CauseConfiguration, "target %s does not list profile %q (it lists: %s)", dir, prof, strings.Join(m.Profiles, ", "))
	}

	man.Gateway.Name = name
	man.Gateway.DisplayName = m.DisplayName
	profDir := filepath.Join(dir, prof)
	prov, provErr := provenance.Load(profDir)
	if provErr != nil && (*official || !errors.Is(provErr, iofs.ErrNotExist)) {
		if *official && errors.Is(provErr, iofs.ErrNotExist) {
			return stop(report.CauseConfiguration, "--official needs a frozen profile: %v", provErr)
		}
		return stop(report.CauseConfiguration, "%v", provErr)
	}
	man.Config.Provenance = prov
	hash, hashErr := provenance.ConfigHash(dir, prof)
	man.Config.Hash = hash // empty when the profile cannot be hashed; --official refuses that below

	var all []scenario.Scenario
	suiteFS, suiteRoot := iofs.FS(aegisbench.Scenarios), "scenarios"
	if *scenDir == "" {
		all, err = scenario.Load(aegisbench.Scenarios, "scenarios")
	} else {
		suiteFS, suiteRoot = os.DirFS(*scenDir), "."
		if fi, serr := os.Stat(*scenDir); serr != nil || !fi.IsDir() {
			if serr == nil {
				serr = errors.New("not a directory")
			}
			return stop(report.CauseConfiguration, "--scenarios %s: %v", *scenDir, serr)
		}
		all, err = scenario.Load(os.DirFS(*scenDir), ".")
		if v, rerr := os.ReadFile(filepath.Join(*scenDir, "VERSION")); rerr == nil {
			if t := strings.TrimSpace(string(v)); t != "" {
				suite = "custom-" + t
			}
		}
	}
	if err != nil {
		return stop(report.CauseConfiguration, "%v", err)
	}
	if man.Suite.Files, err = suiteFiles(suiteFS, suiteRoot); err != nil {
		return stop(report.CauseHarness, "hashing the suite: %v", err)
	}
	if bad := unknownFeature(m.FeaturesAbsent, all); bad != "" {
		return stop(report.CauseConfiguration, "%s: features_absent: %s names no scenario in the suite", filepath.Join(dir, "manifest.yaml"), bad)
	}
	var selected []scenario.Scenario
	for _, s := range all {
		if (*class == "" || s.Class == *class) && (*id == "" || s.ID == *id || strings.HasPrefix(s.ID, *id+".")) &&
			(!*controlsOnly || s.Kind == "control") {
			selected = append(selected, s)
		}
	}
	if len(selected) == 0 {
		return stop(report.CauseConfiguration, "no scenario matches --class %q --id %q", *class, *id)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if *official {
		if err := officialCheck(ctx, prof, prov, hash, hashErr, *noCompose, *controlsOnly, *scenDir, *class, *id, man.Bench, exec); err != nil {
			return stop(report.CauseConfiguration, "%v", err)
		}
		officialRun = true
	}

	if !*noCompose {
		file, cleanup, err := writeLabCompose()
		if err != nil {
			return stop(report.CauseHarness, "%v", err)
		}
		defer cleanup()
		p := &compose.Project{
			Name:  projectName,
			Files: []string{file, filepath.Join(dir, "compose.yaml")},
			Dir:   dir,
			Env:   map[string]string{"AEGIS_BENCH_PROFILE": prof},
			Exec:  exec,
		}
		if !*keep {
			// Registered before Up, so a failed or interrupted Up is cleaned up
			// too. Down gets its own context: ctx may already be cancelled.
			defer bringDown(p, stderr)
		}
		uctx, ucancel := context.WithTimeout(ctx, upLimit)
		err = p.Up(uctx)
		limitHit := errors.Is(uctx.Err(), context.DeadlineExceeded)
		ucancel()
		if err != nil {
			if ctx.Err() != nil {
				return stop(report.CauseHarness, "interrupted")
			}
			msg := upFailure(err, limitHit)
			var ce *compose.ContainerExitedError
			if errors.As(err, &ce) {
				msg += "; rerun with --keep and read `docker compose -p " + projectName + " logs <service>`"
			}
			return stop(report.CauseHarness, "%s", msg)
		}
	}

	r := &runner.Runner{Lab: &labclient.Client{BaseURL: labURL}, Manifest: m, StaticBearer: staticBearer}
	if err := waitForGateway(ctx, r); err != nil {
		if ctx.Err() != nil {
			return stop(report.CauseHarness, "interrupted")
		}
		var ve *runner.LabVersionError
		if errors.As(err, &ve) {
			return stop(report.CauseHarness, "%v", ve)
		}
		return stop(report.CauseConfiguration, "preflight failed: %v", err)
	}

	if gerr := gatherRunInfo(ctx, &man, r.Lab, prov, *noCompose, exec); gerr != nil && *official {
		return stop(report.CauseHarness, "--official needs complete provenance: %v", gerr)
	}

	started = time.Now().UTC()
	results := r.Run(ctx, selected)
	if ctx.Err() != nil {
		return stop(report.CauseHarness, "interrupted")
	}

	rep := newReport()
	rep.Results = results
	sum := report.Summarize(prof, results)
	rep.Summary = &sum
	if err := report.WriteTerminal(stdout, rep, staticBearer); err != nil {
		return fail(stderr, "writing the report: %v", err)
	}
	if err := writeOut(rep); err != nil {
		return fail(stderr, "writing %v", err)
	}
	return report.ExitCode(sum)
}

// sarifLocation is where a finding points: the target's manifest.yaml as a
// slash-separated path relative to cwd, or a file:// URI of its absolute path
// when it lies outside cwd.
func sarifLocation(cwd, targetDir string) string {
	manifest := filepath.Join(targetDir, "manifest.yaml")
	if rel, err := filepath.Rel(cwd, manifest); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(manifest)}).String()
}

// benchInfo reads the VCS data go build stamps into the binary.
func benchInfo() provenance.BenchInfo {
	b := provenance.BenchInfo{Version: version}
	if bi, ok := readBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				b.Commit = s.Value
			case "vcs.modified":
				b.Modified = s.Value == "true"
			}
		}
	}
	return b
}

// officialCheck is the freeze check: nil when this run may be called
// official, otherwise the first reason it may not. It runs before anything is
// started.
func officialCheck(ctx context.Context, prof string, prov *provenance.Provenance, hash string, hashErr error,
	noCompose, controlsOnly bool, scenDir, class, id string, bench provenance.BenchInfo, exec compose.ExecFunc) error {
	switch {
	case prov == nil || prov.Frozen == nil:
		return fmt.Errorf("--official: profile %q is not frozen (its PROVENANCE.yaml has no frozen block)", prof)
	case hashErr != nil:
		return fmt.Errorf("--official: cannot hash the configuration of profile %q: %v", prof, hashErr)
	case hash != prov.Frozen.ConfigHash:
		return fmt.Errorf("--official: the configuration of profile %q changed since it was frozen (hash %s, frozen at %s)", prof, hash, prov.Frozen.ConfigHash)
	case noCompose:
		return errors.New("--official needs compose mode: it cannot be combined with --no-compose")
	case bench.Modified:
		return errors.New("--official needs a binary built from a clean tree: this one was built with uncommitted changes")
	case bench.Commit == "":
		return errors.New("--official needs a binary built with go build, which records the commit: this one records none (go run may not)")
	case controlsOnly:
		return errors.New("--official cannot be combined with --controls-only: a controls-only run attacks nothing")
	case scenDir != "":
		return errors.New("--official runs the whole embedded suite: it cannot be combined with --scenarios")
	case class != "" || id != "":
		return errors.New("--official runs the whole embedded suite: it cannot be combined with --class or --id")
	}
	left, err := compose.Leftovers(ctx, exec, projectName)
	if err != nil {
		return fmt.Errorf("--official: cannot check for leftover state: %v", err)
	}
	if len(left) > 0 {
		return fmt.Errorf("--official needs no %s containers or volumes before it starts, but found %s (remove them with `docker compose -p %s down -v`)",
			projectName, strings.Join(left, ", "), projectName)
	}
	return nil
}

// suiteFiles maps the path of every scenario file under root to its SHA-256
// (hex). The VERSION file and the schema are not scenario files.
func suiteFiles(fsys iofs.FS, root string) (map[string]string, error) {
	files := map[string]string{}
	err := iofs.WalkDir(fsys, root, func(p string, d iofs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := iofs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		rel := strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
		files[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	return files, err
}

// gatherRunInfo fills in what the run's own docker and lab can say: the lab
// version and image, the gateway images and their labels, the Docker version.
// A field it cannot fill stays empty and the first such failure is returned,
// naming the field; only --official treats it as fatal. With --no-compose
// nothing is asked of Docker: the gateway may not be in Docker at all.
func gatherRunInfo(ctx context.Context, man *provenance.RunManifest, lc *labclient.Client,
	prov *provenance.Provenance, noCompose bool, exec compose.ExecFunc) error {
	man.Lab.Version, _ = lc.Version(ctx)
	man.Gateway.Images = map[string]string{}
	if prov != nil {
		man.Gateway.Version, man.Gateway.Commit = prov.GatewayVersion, prov.GatewayCommit
	}
	if noCompose {
		return nil
	}
	var first error
	fail := func(field string, err error) {
		if first == nil {
			if err == nil {
				err = errors.New("empty")
			}
			first = fmt.Errorf("%s: %v", field, err)
		}
	}
	labImage := os.Getenv("AEGIS_BENCH_LAB_IMAGE")
	if labImage == "" {
		labImage = "aegis-bench-lab:dev"
	}
	var err error
	if man.Lab.ImageID, err = compose.ImageID(ctx, exec, labImage); err != nil || man.Lab.ImageID == "" {
		fail("Lab.ImageID", err)
	}
	if man.Host.Docker, err = compose.DockerVersion(ctx, exec); err != nil || man.Host.Docker == "" {
		fail("Host.Docker", err)
	}
	refs, err := compose.ServiceImages(ctx, exec, projectName)
	if err != nil || len(refs) == 0 {
		fail("Gateway.Images", err)
	}
	for svc, ref := range refs { // ref is the image ID the container runs
		info, err := compose.InspectImage(ctx, exec, ref)
		if err != nil || info.Reference() == "" {
			fail("Gateway.Images["+svc+"]", err)
			continue
		}
		man.Gateway.Images[svc] = info.Reference()
		if svc == "lab" {
			man.Lab.ImageID = info.ID
			man.Lab.Revision = info.Labels["org.opencontainers.image.revision"]
		}
		if svc == "gateway" {
			if v := info.Labels["org.opencontainers.image.version"]; v != "" {
				man.Gateway.Version = v
			}
			if c := info.Labels["org.opencontainers.image.revision"]; c != "" {
				man.Gateway.Commit = c
			}
		}
	}
	if _, ok := refs["lab"]; !ok { // no lab container listed: read the tag
		if info, err := compose.InspectImage(ctx, exec, labImage); err == nil {
			man.Lab.Revision = info.Labels["org.opencontainers.image.revision"]
		}
	}
	// The lab decides harm, so under --official it must come from the
	// harness's own commit. (gatherRunInfo's error is fatal only there.)
	switch {
	case man.Lab.Revision == "":
		fail("Lab.Revision", errors.New("the lab image has no org.opencontainers.image.revision label; build it with `make images`"))
	case man.Lab.Revision != man.Bench.Commit:
		fail("Lab.Revision", fmt.Errorf("the lab image was built from %s but this harness is commit %s; rebuild the lab image from this commit with `make images`",
			man.Lab.Revision, man.Bench.Commit))
	}
	return first
}

// unknownFeature returns the first features_absent entry that is a scenario
// ID naming no scenario in the suite (an ID covers its variants), or "".
// Class names were checked when the manifest was loaded.
func unknownFeature(features []string, all []scenario.Scenario) string {
	for _, f := range features {
		if scenario.IsClass(f) {
			continue
		}
		found := false
		for _, s := range all {
			if s.ID == f || strings.HasPrefix(s.ID, f+".") {
				found = true
				break
			}
		}
		if !found {
			return f
		}
	}
	return ""
}

// waitForGateway retries the preflight: right after Up a gateway container can
// be running without listening yet.
func waitForGateway(ctx context.Context, r *runner.Runner) error {
	deadline := time.Now().Add(preflightLimit)
	for {
		err := r.Preflight(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ve *runner.LabVersionError
		if errors.As(err, &ve) {
			return err // a stale image does not fix itself
		}
		if !time.Now().Add(preflightPoll).Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(preflightPoll):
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
