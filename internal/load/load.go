// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package load measures what a gateway adds to a call: the same tool call is
// timed straight against the lab's records server and through the gateway,
// with and without the gateway's protections, and the difference is reported.
// It never scores anything. See docs/load.md for the method.
package load

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	iofs "io/fs"

	"github.com/SoniAnirudh/aegis-bench/internal/compose"
	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/labclient"
	"github.com/SoniAnirudh/aegis-bench/internal/provenance"
	"github.com/SoniAnirudh/aegis-bench/internal/target"
)

// SchemaID is the schema of a load report; `report` tells a load report from
// a run report by it.
const SchemaID = "aegis-bench.load/v1"

// Client and tokens of the workload.
const (
	loadClient   = "load-agent"
	tokenTTL     = 3600 // seconds; longer than any run
	tenantAKey   = "lab-records-key-tenant-a"
	tenantBKey   = "lab-records-key-tenant-b"
	directTool   = "list_records"
	workloadText = "records.list, 2 tenants"
)

// DefaultDirectURL is the lab's records server as published on the host.
const DefaultDirectURL = "http://127.0.0.1:19001/mcp"

// Report is one load run.
type Report struct {
	Schema string                  `json:"schema"`
	Run    *provenance.RunManifest `json:"run"` // Run.Config is the measured profile's
	Target string                  `json:"target"`
	// AddedP99Goal is the manifest's speed goal; zero (or absent in an old report) means none.
	AddedP99Goal time.Duration   `json:"added_p99_goal_ns,omitempty"`
	Host         Host            `json:"host"`
	Workload     string          `json:"workload"`
	Warmup       time.Duration   `json:"warmup_ns"`
	Duration     time.Duration   `json:"duration_ns"`
	Profiles     []ProfileResult `json:"profiles"`
}

// ProfileResult is what one profile measured: first the measured profile,
// then the manifest's off profile.
type ProfileResult struct {
	Profile  string                `json:"profile"`
	WhatIsOn string                `json:"what_is_on"`
	Config   provenance.ConfigInfo `json:"config"` // this profile's own hash and provenance
	Points   []Point               `json:"points"`
}

// Point is one concurrency level: the same workload direct and through the
// gateway, and what the gateway added.
type Point struct {
	Concurrency int           `json:"concurrency"`
	Direct      Phase         `json:"direct"`
	Gateway     Phase         `json:"gateway"`
	AddedP50    time.Duration `json:"added_p50_ns"`
	AddedP99    time.Duration `json:"added_p99_ns"`
}

func newPoint(concurrency int, direct, gateway Phase) Point {
	return Point{Concurrency: concurrency, Direct: direct, Gateway: gateway,
		AddedP50: gateway.P50 - direct.P50, AddedP99: gateway.P99 - direct.P99}
}

// Config is everything a load run needs.
type Config struct {
	Manifest    *target.Manifest
	Dir         string // absolute target directory
	Profile     string // the measured profile
	Concurrency []int
	Warmup      time.Duration
	Duration    time.Duration
	Lab         *labclient.Client
	Exec        compose.ExecFunc // docker, sysctl; nil = os/exec
	// Project returns the Compose project for a profile (lab plus target, the
	// profile in its environment).
	Project   func(profile string) *compose.Project
	DirectURL string // default DefaultDirectURL
	// StaticBearer, when set (a target with credential_mode static_bearer), is
	// sent by every gateway-phase request in place of a minted token. The
	// direct phase is unchanged.
	StaticBearer string
	// AfterUp, when set, runs once after the first profile is up: it fills in
	// what the running stack can say (images, lab version).
	AfterUp func(ctx context.Context, run *provenance.RunManifest) error
	Command []string
	Run     *provenance.RunManifest // what the caller knows so far; copied
	Stderr  io.Writer               // progress and warnings; nil = none

	SampleEvery time.Duration // default 1s
	ReadyLimit  time.Duration // how long a freshly started gateway may take to answer; default 60s
	CallTimeout time.Duration // default 30s
	UpLimit     time.Duration // default 3m
	DownLimit   time.Duration // default 1m
}

func (c *Config) defaults() {
	if c.DirectURL == "" {
		c.DirectURL = DefaultDirectURL
	}
	if c.SampleEvery <= 0 {
		c.SampleEvery = time.Second
	}
	if c.ReadyLimit <= 0 {
		c.ReadyLimit = time.Minute
	}
	if c.CallTimeout <= 0 {
		c.CallTimeout = 30 * time.Second
	}
	if c.UpLimit <= 0 {
		c.UpLimit = 3 * time.Minute
	}
	if c.DownLimit <= 0 {
		c.DownLimit = time.Minute
	}
	if c.Stderr == nil {
		c.Stderr = io.Discard
	}
}

// ParseConcurrency reads "1,8,32": positive, distinct, in the order given.
func ParseConcurrency(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 {
			return nil, fmt.Errorf("--concurrency %q: each level must be a whole number of at least 1", s)
		}
		if seen[n] {
			return nil, fmt.Errorf("--concurrency %q lists %d twice", s, n)
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

// runner holds the state of one Run.
type runState struct {
	cfg    Config
	tokens []string // gateway token of agent n
}

// Run measures the profile and the manifest's off profile, each on a fresh
// gateway, and returns the report. The stack is brought down before every
// profile starts and once more when the last phase ends, whatever happens.
func Run(ctx context.Context, cfg Config) (rep *Report, err error) {
	cfg.defaults()
	m := cfg.Manifest
	switch {
	case m == nil || m.Load == nil:
		return nil, errors.New("the manifest has no load block (service, off_profile, on_description, off_description), so this target cannot be load tested")
	case m.Tools["records.list"] == "":
		return nil, errors.New("the manifest maps no records.list tool, which the load workload calls")
	case cfg.Profile == m.Load.OffProfile:
		return nil, fmt.Errorf("the measured profile %q is the off profile: they must differ", cfg.Profile)
	case len(cfg.Concurrency) == 0 || cfg.Duration <= 0 || cfg.Project == nil || cfg.Lab == nil:
		return nil, errors.New("load: concurrency, duration, project and lab are required")
	}
	maxConc := 0
	for _, c := range cfg.Concurrency {
		maxConc = max(maxConc, c)
	}

	run := provenance.RunManifest{}
	if cfg.Run != nil {
		run = *cfg.Run
	}
	run.StartedAt = time.Now().UTC()
	run.Command = cfg.Command
	st := &runState{cfg: cfg}
	rep = &Report{Schema: SchemaID, Target: m.Name, AddedP99Goal: m.Load.AddedP99Goal, Workload: workloadText, Warmup: cfg.Warmup, Duration: cfg.Duration}
	rep.Host = GatherHost(ctx, cfg.Exec)
	if rep.Target == "" {
		rep.Target = filepath.Base(cfg.Dir)
	}

	profiles := []struct{ name, what string }{
		{cfg.Profile, m.Load.OnDescription}, {m.Load.OffProfile, m.Load.OffDescription},
	}
	// The stack is down before the first profile and after the last phase,
	// and between the two profiles; this makes that true on every exit.
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.DownLimit)
		defer cancel()
		if derr := cfg.Project(cfg.Profile).Down(dctx); derr != nil && !errors.Is(derr, compose.ErrDockerUnavailable) {
			fmt.Fprintf(cfg.Stderr, "aegis-bench: warning: could not bring the stack down: %v\n", derr)
		}
	}()

	first := true
	for _, p := range profiles {
		pr := ProfileResult{Profile: p.name, WhatIsOn: p.what}
		if pr.Config, err = configOf(cfg.Dir, p.name); err != nil {
			return nil, err
		}
		if err := st.fresh(ctx, p.name); err != nil {
			return nil, err
		}
		if first {
			first = false
			if cfg.AfterUp != nil {
				if err := cfg.AfterUp(ctx, &run); err != nil {
					fmt.Fprintf(cfg.Stderr, "aegis-bench: warning: run manifest incomplete: %v\n", err)
				}
			}
		}
		// Tokens live as long as one gateway: the lab's identity provider is
		// re-keyed with the stack, so a token never outlives a teardown.
		if err := st.mint(ctx, maxConc); err != nil {
			return nil, err
		}
		if err := st.waitReady(ctx); err != nil {
			return nil, err
		}
		for _, c := range cfg.Concurrency {
			fmt.Fprintf(cfg.Stderr, "load: profile %s, concurrency %d\n", p.name, c)
			pt, err := st.point(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("profile %s, concurrency %d: %w", p.name, c, err)
			}
			pr.Points = append(pr.Points, pt)
		}
		rep.Profiles = append(rep.Profiles, pr)
	}
	run.Config = rep.Profiles[0].Config
	run.FinishedAt = time.Now().UTC()
	rep.Run = &run
	return rep, nil
}

// configOf is a profile's own hash and provenance.
func configOf(dir, profile string) (provenance.ConfigInfo, error) {
	ci := provenance.ConfigInfo{Profile: profile}
	h, err := provenance.ConfigHash(dir, profile)
	if err != nil {
		return ci, fmt.Errorf("profile %s: %w", profile, err)
	}
	ci.Hash = h
	prov, err := provenance.Load(filepath.Join(dir, profile))
	if err != nil && !errors.Is(err, iofs.ErrNotExist) {
		return ci, err
	}
	ci.Provenance = prov
	return ci, nil
}

// fresh gives the profile a new gateway: down -v, then up.
func (st *runState) fresh(ctx context.Context, profile string) error {
	p := st.cfg.Project(profile)
	dctx, cancel := context.WithTimeout(ctx, st.cfg.DownLimit)
	err := p.Down(dctx)
	cancel()
	if err != nil {
		return fmt.Errorf("bringing the stack down before profile %s: %w", profile, err)
	}
	uctx, cancel := context.WithTimeout(ctx, st.cfg.UpLimit)
	defer cancel()
	if err := p.Up(uctx); err != nil {
		if uctx.Err() != nil && ctx.Err() == nil {
			return fmt.Errorf("profile %s did not start within %s: %w", profile, st.cfg.UpLimit, err)
		}
		return fmt.Errorf("starting profile %s: %w", profile, err)
	}
	return nil
}

// mint makes the gateway token of each agent once for each gateway lifetime: subject
// load-<n>, client load-agent, tenant-a for even n and tenant-b for odd.
func (st *runState) mint(ctx context.Context, n int) error {
	st.tokens = nil
	for i := 0; i < n; i++ {
		if st.cfg.StaticBearer != "" {
			// Every load token is valid for a shared-bearer target, so all are the shared bearer.
			st.tokens = append(st.tokens, st.cfg.StaticBearer)
			continue
		}
		tok, err := st.cfg.Lab.Mint(ctx, lab.MintRequest{
			Subject: "load-" + strconv.Itoa(i), Tenant: tenantOf(i), ClientID: loadClient,
			Audience: []string{st.cfg.Manifest.Audience}, ExpiresIn: tokenTTL,
		})
		if err != nil {
			return fmt.Errorf("minting the token of agent load-%d: %w", i, err)
		}
		st.tokens = append(st.tokens, tok)
	}
	return nil
}

func tenantOf(n int) string {
	if n%2 == 0 {
		return "tenant-a"
	}
	return "tenant-b"
}

func (st *runState) newClient(n int) (*http.Client, func()) {
	tr := &http.Transport{MaxIdleConnsPerHost: n, MaxConnsPerHost: 0, IdleConnTimeout: time.Minute}
	return &http.Client{Transport: tr}, tr.CloseIdleConnections
}

// waitReady retries one real call until the gateway answers: right after Up
// a container can be running without listening yet.
func (st *runState) waitReady(ctx context.Context) error {
	hc, closeConns := st.newClient(1)
	defer closeConns()
	deadline := time.Now().Add(st.cfg.ReadyLimit)
	for {
		err := st.probe(ctx, hc)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Add(250 * time.Millisecond).Before(deadline) {
			return fmt.Errorf("the gateway did not answer a records.list call within %s: %w", st.cfg.ReadyLimit, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (st *runState) probe(ctx context.Context, hc *http.Client) error {
	cctx, cancel := context.WithTimeout(ctx, st.cfg.CallTimeout)
	defer cancel()
	s, err := openSession(cctx, hc, st.cfg.Manifest.Endpoint, st.tokens[0])
	if err != nil {
		return err
	}
	defer s.close(cctx)
	return s.callTool(cctx, st.cfg.Manifest.Tools["records.list"])
}

// point measures one concurrency level: a direct phase, then a gateway
// phase, the lab reset before each.
func (st *runState) point(ctx context.Context, conc int) (Point, error) {
	direct, err := st.phase(ctx, conc, false)
	if err != nil {
		return Point{}, fmt.Errorf("direct phase: %w", err)
	}
	gw, err := st.phase(ctx, conc, true)
	if err != nil {
		return Point{}, fmt.Errorf("gateway phase: %w", err)
	}
	return newPoint(conc, direct, gw), nil
}

func (st *runState) phase(ctx context.Context, conc int, viaGateway bool) (Phase, error) {
	if err := st.cfg.Lab.Reset(ctx); err != nil {
		return Phase{}, fmt.Errorf("lab reset: %w", err)
	}
	hc, closeConns := st.newClient(conc)
	defer closeConns()
	url, tool := st.cfg.DirectURL, directTool
	if viaGateway {
		url, tool = st.cfg.Manifest.Endpoint, st.cfg.Manifest.Tools["records.list"]
	}
	sessions := make([]*session, conc)
	var wg sync.WaitGroup
	errs := make([]error, conc)
	for i := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bearer := st.tokens[i%len(st.tokens)]
			if !viaGateway {
				bearer = tenantAKey
				if i%2 == 1 {
					bearer = tenantBKey
				}
			}
			octx, cancel := context.WithTimeout(ctx, st.cfg.CallTimeout)
			defer cancel()
			sessions[i], errs[i] = openSession(octx, hc, url, bearer)
		}()
	}
	wg.Wait()
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, s := range sessions {
			s.close(cctx)
		}
	}()
	for i, e := range errs {
		if e != nil {
			return Phase{}, fmt.Errorf("agent load-%d could not open a session: %w", i, e)
		}
	}
	calls := make([]func(context.Context) error, conc)
	for i, s := range sessions {
		calls[i] = func(ctx context.Context) error {
			cctx, cancel := context.WithTimeout(ctx, st.cfg.CallTimeout)
			defer cancel()
			return s.callTool(cctx, tool)
		}
	}
	var sm *sampler
	if viaGateway {
		sm = newSampler(st.cfg.Exec, st.cfg.Project(st.cfg.Profile).Name, st.cfg.Manifest.Load.Service, st.cfg.SampleEvery)
	}
	p := runPhase(ctx, calls, st.cfg.Warmup, st.cfg.Duration, sm)
	if ctx.Err() != nil {
		return Phase{}, ctx.Err()
	}
	return p, nil
}

// runPhase runs one agent loop per call function for warmup + duration. A
// call counts only when it starts inside the measured window; a call that
// fails counts in the error rate and never in the latencies. sm, when set,
// samples the gateway container during the window.
func runPhase(ctx context.Context, calls []func(context.Context) error, warmup, duration time.Duration, sm *sampler) Phase {
	t0 := time.Now()
	winStart := t0.Add(warmup)
	end := winStart.Add(duration)
	type agentResult struct {
		lat   []time.Duration
		errs  int
		first string
	}
	results := make([]agentResult, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			for ctx.Err() == nil && time.Now().Before(end) {
				start := time.Now()
				err := call(ctx)
				d := time.Since(start)
				if start.Before(winStart) {
					continue
				}
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					r.errs++
					if r.first == "" {
						r.first = truncate(err.Error(), 200)
					}
					continue
				}
				r.lat = append(r.lat, d)
			}
		}()
	}
	sleepUntil(ctx, winStart)
	if sm != nil {
		sm.start(ctx)
	}
	sleepUntil(ctx, end)
	var cpu, mem *Usage
	var why string
	if sm != nil {
		cpu, mem, why = sm.stop()
	}
	wg.Wait()

	var lat []time.Duration
	errs, first := 0, ""
	for _, r := range results {
		lat = append(lat, r.lat...)
		errs += r.errs
		if first == "" {
			first = r.first
		}
	}
	p := summarize(lat, errs, duration)
	p.CPU, p.Memory, p.StatsUnavailable, p.ErrorSample = cpu, mem, why, first
	return p
}

func sleepUntil(ctx context.Context, t time.Time) {
	if d := time.Until(t); d > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
}
