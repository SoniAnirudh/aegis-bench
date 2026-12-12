// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"context"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSamplerReadsDockerStats(t *testing.T) {
	var n atomic.Int64
	ex := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		switch {
		case contains(args, "ps"):
			return []byte("abc123\n"), nil
		case contains(args, "stats"):
			if n.Add(1)%2 == 1 {
				return []byte(`{"CPUPerc":"10.00%","MemUsage":"100MiB / 2GiB"}`), nil
			}
			return []byte(`{"CPUPerc":"30.00%","MemUsage":"1.5GiB / 2GiB"}`), nil
		}
		return nil, nil
	}
	sm := newSampler(ex, "aegis-bench", "gateway", 10*time.Millisecond)
	sm.start(context.Background())
	time.Sleep(120 * time.Millisecond)
	cpu, mem, why := sm.stop()
	if why != "" || cpu == nil || mem == nil {
		t.Fatalf("%v %v %q", cpu, mem, why)
	}
	if cpu.Max != 30 || cpu.Mean < 10 || cpu.Mean > 30 || mem.Max != 1.5*1024*1024*1024 {
		t.Fatalf("%+v %+v", cpu, mem)
	}
}

func TestSamplerReasons(t *testing.T) {
	missing := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		return nil, &exec.Error{Name: "docker", Err: exec.ErrNotFound}
	}
	empty := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		return []byte("\n"), nil
	}
	garbled := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		if contains(args, "ps") {
			return []byte("abc\n"), nil
		}
		return []byte("not json"), nil
	}
	for name, ex := range map[string]func(context.Context, []string, string, ...string) ([]byte, error){
		"docker": missing, "container": empty, "unreadable": garbled,
	} {
		sm := newSampler(ex, "aegis-bench", "gateway", 5*time.Millisecond)
		sm.start(context.Background())
		time.Sleep(30 * time.Millisecond)
		cpu, mem, why := sm.stop()
		if cpu != nil || mem != nil || why == "" || !strings.Contains(strings.ToLower(why), name) {
			t.Errorf("%s: %v %v %q", name, cpu, mem, why)
		}
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]float64{"64MiB": 64 << 20, "1.5GiB": 1.5 * (1 << 30), "512kB": 512000, "10KiB": 10240, "7B": 7, "2MB": 2e6} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := parseSize("lots"); err == nil {
		t.Error("lots")
	}
}
