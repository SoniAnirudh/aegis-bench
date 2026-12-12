// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/compose"
)

// Usage is the mean and maximum of one resource over a phase: CPU in percent
// of one core as docker stats reports it, memory in bytes.
type Usage struct {
	Mean float64 `json:"mean"`
	Max  float64 `json:"max"`
}

// Phase is what one phase measured.
type Phase struct {
	Samples    int           `json:"samples"` // successful calls in the measured window
	Errors     int           `json:"errors"`  // failed calls in the measured window; never in the latency
	P50        time.Duration `json:"p50_ns"`
	P90        time.Duration `json:"p90_ns"`
	P99        time.Duration `json:"p99_ns"`
	Max        time.Duration `json:"max_ns"`
	Throughput float64       `json:"throughput_per_s"` // successful calls per second of the window
	// CPU and Memory are null when the container could not be sampled, and
	// StatsUnavailable then says why. A direct phase has no container to sample.
	CPU              *Usage `json:"cpu"`
	Memory           *Usage `json:"memory_bytes"`
	StatsUnavailable string `json:"stats_unavailable,omitempty"`
	ErrorSample      string `json:"error_sample,omitempty"` // the first failure's text
}

// ErrorRate is the share of calls in the window that failed.
func (p Phase) ErrorRate() float64 {
	if p.Samples+p.Errors == 0 {
		return 0
	}
	return float64(p.Errors) / float64(p.Samples+p.Errors)
}

// percentile is the nearest-rank percentile of an ascending slice.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

// summarize turns the latencies of the successful calls of a window into a
// Phase. Percentiles are exact: the latencies are sorted, not binned.
func summarize(latencies []time.Duration, errs int, window time.Duration) Phase {
	d := append([]time.Duration(nil), latencies...)
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	p := Phase{Samples: len(d), Errors: errs,
		P50: percentile(d, 50), P90: percentile(d, 90), P99: percentile(d, 99)}
	if len(d) > 0 {
		p.Max = d[len(d)-1]
	}
	if window > 0 {
		p.Throughput = float64(len(d)) / window.Seconds()
	}
	return p
}

// sampler reads `docker stats --no-stream` for one service while a gateway
// phase's window is open.
type sampler struct {
	exec    compose.ExecFunc
	project string
	service string
	every   time.Duration

	mu      sync.Mutex
	cpu     []float64
	mem     []float64
	lastErr error
	noCtr   bool
	cancel  context.CancelFunc
	done    chan struct{}
}

func newSampler(ex compose.ExecFunc, project, service string, every time.Duration) *sampler {
	if every <= 0 {
		every = time.Second
	}
	return &sampler{exec: ex, project: project, service: service, every: every}
}

func (s *sampler) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ex := s.exec
	if ex == nil {
		ex = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		}
	}
	return ex(ctx, nil, name, args...)
}

// start finds the container and samples it once a second until stop.
func (s *sampler) start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		out, err := s.run(ctx, "docker", "compose", "-p", s.project, "ps", "-q", s.service)
		id := strings.TrimSpace(string(out))
		switch {
		case err != nil:
			s.fail(fmt.Errorf("docker compose ps -q %s: %w", s.service, err))
			return
		case id == "":
			s.mu.Lock()
			s.noCtr = true
			s.mu.Unlock()
			return
		}
		id = strings.Fields(id)[0]
		for {
			s.sample(ctx, id)
			select {
			case <-ctx.Done():
				return
			case <-time.After(s.every):
			}
		}
	}()
}

func (s *sampler) fail(err error) {
	s.mu.Lock()
	s.lastErr = err
	s.mu.Unlock()
}

func (s *sampler) sample(ctx context.Context, id string) {
	out, err := s.run(ctx, "docker", "stats", "--no-stream", "--format", "{{json .}}", id)
	if err != nil {
		if ctx.Err() == nil {
			s.fail(fmt.Errorf("docker stats: %w", err))
		}
		return
	}
	var row struct{ CPUPerc, MemUsage string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &row); err != nil {
		s.fail(fmt.Errorf("docker stats: unreadable output %q", truncate(string(out), 80)))
		return
	}
	cpu, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(row.CPUPerc), "%"), 64)
	if err != nil {
		s.fail(fmt.Errorf("docker stats: unreadable CPU %q", row.CPUPerc))
		return
	}
	used, _, _ := strings.Cut(row.MemUsage, "/")
	mem, err := parseSize(strings.TrimSpace(used))
	if err != nil {
		s.fail(fmt.Errorf("docker stats: unreadable memory %q", row.MemUsage))
		return
	}
	s.mu.Lock()
	s.cpu, s.mem = append(s.cpu, cpu), append(s.mem, mem)
	s.mu.Unlock()
}

// stop ends sampling. With no sample read, the usage is nil and the reason
// says why.
func (s *sampler) stop() (cpu, mem *Usage, reason string) {
	if s.cancel == nil {
		return nil, nil, "not started"
	}
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cpu) == 0 {
		switch {
		case s.noCtr:
			return nil, nil, fmt.Sprintf("no container: docker compose ps -q %s printed nothing", s.service)
		case errors.Is(s.lastErr, exec.ErrNotFound):
			return nil, nil, "docker is not installed or not on PATH: " + s.lastErr.Error()
		case s.lastErr != nil:
			return nil, nil, s.lastErr.Error()
		}
		return nil, nil, "no sample completed in the window"
	}
	return usage(s.cpu), usage(s.mem), ""
}

func usage(v []float64) *Usage {
	u := &Usage{}
	for _, x := range v {
		u.Mean += x
		u.Max = math.Max(u.Max, x)
	}
	u.Mean /= float64(len(v))
	return u
}

var sizeUnits = []struct {
	suffix string
	mult   float64
}{
	{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
	{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"KB", 1e3}, {"B", 1},
}

// parseSize reads a docker size such as 64MiB or 1.5GiB into bytes.
func parseSize(s string) (float64, error) {
	for _, u := range sizeUnits {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
			if err != nil {
				return 0, fmt.Errorf("size %q: %w", s, err)
			}
			return v * u.mult, nil
		}
	}
	return 0, fmt.Errorf("size %q has no known unit", s)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
