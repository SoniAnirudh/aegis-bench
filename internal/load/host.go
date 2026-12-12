// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/SoniAnirudh/aegis-bench/internal/compose"
)

// Host is the machine a load run measured on. A latency number means little
// without it, and Docker Desktop's VM changes what the gateway's CPU means.
type Host struct {
	CPU         string `json:"cpu"`          // "unknown" when it could not be read
	Cores       int    `json:"cores"`        // runtime.NumCPU()
	MemoryBytes int64  `json:"memory_bytes"` // 0 when it could not be read
	DockerOS    string `json:"docker_os"`    // docker info --format '{{.OperatingSystem}}'
	// DockerInVM is true when Docker runs in a VM (Docker Desktop), null when
	// Docker could not say.
	DockerInVM *bool `json:"docker_in_vm"`
}

// GatherHost reads the host facts: sysctl on macOS, /proc on Linux, and
// docker info for the VM. A fact it cannot read stays unknown.
func GatherHost(ctx context.Context, ex compose.ExecFunc) Host {
	return gatherHost(ctx, ex, runtime.GOOS, os.ReadFile)
}

func gatherHost(ctx context.Context, ex compose.ExecFunc, goos string, readFile func(string) ([]byte, error)) Host {
	if ex == nil {
		ex = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		}
	}
	h := Host{CPU: "unknown", Cores: runtime.NumCPU()}
	switch goos {
	case "darwin":
		if out, err := ex(ctx, nil, "sysctl", "-n", "machdep.cpu.brand_string"); err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				h.CPU = s
			}
		}
		if out, err := ex(ctx, nil, "sysctl", "-n", "hw.memsize"); err == nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil {
				h.MemoryBytes = n
			}
		}
	case "linux":
		if b, err := readFile("/proc/cpuinfo"); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
					h.CPU = strings.TrimSpace(v)
					break
				}
			}
		}
		if b, err := readFile("/proc/meminfo"); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == "MemTotal:" {
					if n, err := strconv.ParseInt(f[1], 10, 64); err == nil {
						h.MemoryBytes = n * 1024
					}
					break
				}
			}
		}
	}
	if out, err := ex(ctx, nil, "docker", "info", "--format", "{{.OperatingSystem}}"); err == nil {
		h.DockerOS = strings.TrimSpace(string(out))
		vm := strings.Contains(h.DockerOS, "Docker Desktop")
		h.DockerInVM = &vm
	}
	return h
}
