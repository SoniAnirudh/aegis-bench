// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type call struct {
	env  []string
	name string
	args []string
}

func fake(out string, err error, calls *[]call) ExecFunc {
	return func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, call{env, name, args})
		return []byte(out), err
	}
}

func project(exec ExecFunc) *Project {
	return &Project{
		Name:  "aegis-bench",
		Files: []string{"/tmp/lab.yaml", "/tmp/target.yaml"},
		Dir:   "/tmp/target",
		Env:   map[string]string{"AEGIS_BENCH_PROFILE": "default"},
		Exec:  exec,
	}
}

func TestUpBuildsCommand(t *testing.T) {
	var calls []call
	p := project(fake("", nil, &calls))
	if err := p.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].name != "docker" {
		t.Fatalf("calls = %+v", calls)
	}
	want := []string{"compose", "-p", "aegis-bench", "--project-directory", "/tmp/target",
		"-f", "/tmp/lab.yaml", "-f", "/tmp/target.yaml", "up", "-d", "--wait"}
	if !reflect.DeepEqual(calls[0].args, want) {
		t.Fatalf("args = %v, want %v", calls[0].args, want)
	}
	found := false
	for _, e := range calls[0].env {
		if e == "AEGIS_BENCH_PROFILE=default" {
			found = true
		}
	}
	if !found {
		t.Fatalf("env = %v", calls[0].env)
	}
}

func TestDownBuildsCommand(t *testing.T) {
	var calls []call
	p := project(fake("", nil, &calls))
	if err := p.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"compose", "-p", "aegis-bench", "--project-directory", "/tmp/target",
		"-f", "/tmp/lab.yaml", "-f", "/tmp/target.yaml", "down", "-v", "--remove-orphans"}
	if len(calls) != 1 || !reflect.DeepEqual(calls[0].args, want) {
		t.Fatalf("calls = %+v", calls)
	}
}

func TestUpDockerDaemonDown(t *testing.T) {
	var calls []call
	p := project(fake("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n", errors.New("exit status 1"), &calls))
	err := p.Up(context.Background())
	if !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestUpPortInUse(t *testing.T) {
	var calls []call
	p := project(fake("Error response from daemon: failed to set up container networking: driver failed programming external connectivity: Bind for 127.0.0.1:18080 failed: port is already allocated\n", errors.New("exit status 1"), &calls))
	err := p.Up(context.Background())
	var pe *PortInUseError
	if !errors.As(err, &pe) || pe.Port != "18080" {
		t.Fatalf("err = %v", err)
	}
}

func TestUpAddressInUse(t *testing.T) {
	var calls []call
	p := project(fake("listen tcp4 127.0.0.1:19090: bind: address already in use\n", errors.New("exit status 1"), &calls))
	var pe *PortInUseError
	if err := p.Up(context.Background()); !errors.As(err, &pe) || pe.Port != "19090" {
		t.Fatalf("err = %v", err)
	}
}

func TestUpPortInUseDocker28(t *testing.T) {
	var calls []call
	p := project(fake("Error response from daemon: failed to set up container networking: failed to bind host port for 127.0.0.1:18080:172.18.0.3:8080/tcp: address already in use\n", errors.New("exit status 1"), &calls))
	var pe *PortInUseError
	if err := p.Up(context.Background()); !errors.As(err, &pe) || pe.Port != "18080" {
		t.Fatalf("err = %v", err)
	}
}

func TestUpContainerExitedIsTyped(t *testing.T) {
	var calls []call
	p := project(fake(" Container aegis-bench-gateway-1  Starting\ncontainer aegis-bench-gateway-1 exited (1)\n", errors.New("exit status 1"), &calls))
	err := p.Up(context.Background())
	var ce *ContainerExitedError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "container aegis-bench-gateway-1 exited (1)") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpMissingImage(t *testing.T) {
	var calls []call
	p := project(fake("Error response from daemon: pull access denied for aegis-bench-lab, repository does not exist\n", errors.New("exit status 1"), &calls))
	err := p.Up(context.Background())
	if !errors.Is(err, ErrImageMissing) || !strings.Contains(err.Error(), "make images") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpOtherFailureCarriesLastLine(t *testing.T) {
	var calls []call
	p := project(fake("first\ncontainer gateway exited (1)\n\n", errors.New("exit status 1"), &calls))
	err := p.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "container gateway exited (1)") || strings.Contains(err.Error(), "first") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpDockerMissingFromPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	p := project(nil) // default exec
	if err := p.Up(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestUpRefusesEmptyProject(t *testing.T) {
	for _, mod := range []func(*Project){
		func(p *Project) { p.Name = "" },
		func(p *Project) { p.Files = nil },
	} {
		var calls []call
		p := project(fake("", nil, &calls))
		mod(p)
		if err := p.Up(context.Background()); err == nil {
			t.Error("Up: want error")
		}
		if err := p.Down(context.Background()); err == nil {
			t.Error("Down: want error")
		}
		if len(calls) != 0 {
			t.Errorf("Exec called: %+v", calls)
		}
	}
}

// byCommand answers each docker command by its first argument and records it.
func byCommand(answers map[string]string, calls *[]call) ExecFunc {
	return func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, call{env, name, args})
		return []byte(answers[args[0]]), nil
	}
}

func TestLeftovers(t *testing.T) {
	var calls []call
	got, err := Leftovers(context.Background(), byCommand(map[string]string{"ps": "abc123\n", "volume": "aegis-bench_state\n"}, &calls), "aegis-bench")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"abc123", "aegis-bench_state"}) {
		t.Fatalf("got %v", got)
	}
	want := [][]string{
		{"ps", "-aq", "--filter", "label=com.docker.compose.project=aegis-bench"},
		{"volume", "ls", "-q", "--filter", "label=com.docker.compose.project=aegis-bench"},
	}
	if len(calls) != 2 || !reflect.DeepEqual(calls[0].args, want[0]) || !reflect.DeepEqual(calls[1].args, want[1]) {
		t.Fatalf("calls = %+v", calls)
	}

	for name, ans := range map[string]map[string]string{
		"container only": {"ps": "c1\n"},
		"volume only":    {"volume": "v1\n"},
	} {
		got, err := Leftovers(context.Background(), byCommand(ans, &calls), "aegis-bench")
		if err != nil || len(got) != 1 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}

	got, err = Leftovers(context.Background(), byCommand(map[string]string{"ps": "\n", "volume": "  \n"}, &calls), "aegis-bench")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty output: %v %v", got, err)
	}

	_, err = Leftovers(context.Background(), fake("Cannot connect to the Docker daemon", errors.New("exit 1"), &calls), "aegis-bench")
	if !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Leftovers(context.Background(), nil, ""); err == nil {
		t.Fatal("empty project accepted")
	}
}

func TestImageQueries(t *testing.T) {
	var calls []call
	ex := ExecFunc(func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{env, name, args})
		switch {
		case args[0] == "ps":
			return []byte("gateway cgw\nlab clab\n\n"), nil
		case args[0] == "inspect":
			if args[len(args)-1] == "cgw" {
				return []byte("sha256:gwid\n"), nil
			}
			return []byte("sha256:labid\n"), nil
		case args[0] == "image" && args[2] == "--format":
			return []byte("sha256:labid\n"), nil
		case args[0] == "image":
			return []byte(`[{"Id":"sha256:gwid","RepoDigests":["gw@sha256:dig"],"Config":{"Labels":{"org.opencontainers.image.version":"1.2.3"}}}]`), nil
		case args[0] == "version":
			return []byte("27.1.0\n"), nil
		}
		return nil, errors.New("unexpected " + strings.Join(args, " "))
	})
	refs, err := ServiceImages(context.Background(), ex, "aegis-bench")
	if err != nil || !reflect.DeepEqual(refs, map[string]string{"gateway": "sha256:gwid", "lab": "sha256:labid"}) {
		t.Fatalf("%v %v", refs, err)
	}
	info, err := InspectImage(context.Background(), ex, "sha256:gwid")
	if err != nil || info.ID != "sha256:gwid" || info.Digest != "gw@sha256:dig" || info.Labels["org.opencontainers.image.version"] != "1.2.3" {
		t.Fatalf("%+v %v", info, err)
	}
	if info.Reference() != "gw@sha256:dig" {
		t.Fatalf("reference %q", info.Reference())
	}
	if (ImageInfo{ID: "sha256:x"}).Reference() != "sha256:x" {
		t.Fatal("no digest: want the image ID")
	}
	id, err := ImageID(context.Background(), ex, "aegis-bench-lab:dev")
	if err != nil || id != "sha256:labid" {
		t.Fatalf("%q %v", id, err)
	}
	v, err := DockerVersion(context.Background(), ex)
	if err != nil || v != "27.1.0" {
		t.Fatalf("%q %v", v, err)
	}
}
