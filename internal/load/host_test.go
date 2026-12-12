// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"context"
	"errors"
	"testing"
)

func TestHostFactsLinux(t *testing.T) {
	read := func(p string) ([]byte, error) {
		switch p {
		case "/proc/cpuinfo":
			return []byte("processor\t: 0\nmodel name\t: Linux CPU 3\n"), nil
		case "/proc/meminfo":
			return []byte("MemTotal:       16384 kB\n"), nil
		}
		return nil, errors.New("no")
	}
	ex := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		return []byte("Ubuntu 24.04\n"), nil
	}
	h := gatherHost(context.Background(), ex, "linux", read)
	if h.CPU != "Linux CPU 3" || h.MemoryBytes != 16384*1024 || h.DockerInVM == nil || *h.DockerInVM || h.DockerOS != "Ubuntu 24.04" {
		t.Fatalf("%+v", h)
	}
}

func TestHostFactsUnknown(t *testing.T) {
	ex := func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		return nil, errors.New("gone")
	}
	h := gatherHost(context.Background(), ex, "darwin", func(string) ([]byte, error) { return nil, errors.New("no") })
	if h.CPU != "unknown" || h.MemoryBytes != 0 || h.DockerInVM != nil {
		t.Fatalf("%+v", h)
	}
}
