// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package compose runs Docker Compose for one named project: the lab plus the
// target under test. It is a thin wrapper that turns the failures a user can
// act on (Docker not running, a port in use, an image not built) into plain
// errors.
package compose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

// ErrDockerUnavailable means the docker command is missing or its daemon is
// not reachable.
var ErrDockerUnavailable = errors.New("docker is not running or not installed")

// ErrImageMissing means Compose could not find or pull an image the lab or the
// target needs; the images are built locally with `make images`.
var ErrImageMissing = errors.New("a required Docker image is missing (run `make images` to build the lab and pass-through images)")

// PortInUseError means a host port the lab or the target publishes is taken.
type PortInUseError struct{ Port string }

func (e *PortInUseError) Error() string {
	return fmt.Sprintf("host port %s is already in use (another benchmark run or service is holding it)", e.Port)
}

// ContainerExitedError means a container exited while the project was
// starting. Line is Compose's last line of output.
type ContainerExitedError struct{ Line string }

func (e *ContainerExitedError) Error() string { return "docker compose: " + e.Line }

// ExecFunc runs a command and returns its combined output. env entries
// ("KEY=value") are appended to the process environment.
type ExecFunc func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

// Project is one Compose project.
type Project struct {
	Name  string            // project name; never empty
	Files []string          // absolute paths, lab file first
	Dir   string            // --project-directory: the target directory
	Env   map[string]string // extra environment, e.g. AEGIS_BENCH_PROFILE
	Exec  ExecFunc          // nil = os/exec
}

var (
	portBind = regexp.MustCompile(`Bind for \S*?:(\d+) failed`)
	portAddr = regexp.MustCompile(`:(\d+): bind: address already in use`)
	// Docker 28 and later: "failed to bind host port for 127.0.0.1:18080:172.18.0.3:8080/tcp: address already in use".
	portHost = regexp.MustCompile(`failed to bind host port for \S*?:(\d+):\S+: address already in use`)
	exited   = regexp.MustCompile(`(?i)container \S+ exited \(\d+\)`)
)

// Up starts the project and waits until its services are healthy.
func (p *Project) Up(ctx context.Context) error {
	out, err := p.run(ctx, "up", "-d", "--wait")
	if err == nil {
		return nil
	}
	return classify(out, err)
}

// Down removes the project's containers, networks and volumes.
func (p *Project) Down(ctx context.Context) error {
	out, err := p.run(ctx, "down", "-v", "--remove-orphans")
	if err == nil {
		return nil
	}
	return classify(out, err)
}

func (p *Project) run(ctx context.Context, sub ...string) ([]byte, error) {
	// down -v --remove-orphans deletes everything in the named project: never
	// run it against an unnamed (default) project.
	if p.Name == "" {
		return nil, errors.New("compose: project name is empty")
	}
	if len(p.Files) == 0 {
		return nil, errors.New("compose: no compose files")
	}
	args := []string{"compose", "-p", p.Name}
	if p.Dir != "" {
		args = append(args, "--project-directory", p.Dir)
	}
	for _, f := range p.Files {
		args = append(args, "-f", f)
	}
	args = append(args, sub...)

	keys := make([]string, 0, len(p.Env))
	for k := range p.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+p.Env[k])
	}

	ex := p.Exec
	if ex == nil {
		ex = osExec
	}
	return ex(ctx, env, "docker", args...)
}

func osExec(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	return cmd.CombinedOutput()
}

func classify(out []byte, err error) error {
	text := string(out)
	switch {
	case errors.Is(err, exec.ErrNotFound), strings.Contains(text, "Cannot connect to the Docker daemon"):
		return ErrDockerUnavailable
	case strings.Contains(text, "port is already allocated"), strings.Contains(text, "address already in use"):
		port := "unknown"
		if m := portBind.FindStringSubmatch(text); m != nil {
			port = m[1]
		} else if m := portHost.FindStringSubmatch(text); m != nil {
			port = m[1]
		} else if m := portAddr.FindStringSubmatch(text); m != nil {
			port = m[1]
		}
		return &PortInUseError{Port: port}
	case strings.Contains(text, "pull access denied"), strings.Contains(text, "No such image"), strings.Contains(text, "manifest unknown"):
		return ErrImageMissing
	}
	if line := lastLine(text); line != "" {
		if exited.MatchString(text) {
			return &ContainerExitedError{Line: line}
		}
		return fmt.Errorf("docker compose: %s", line)
	}
	return fmt.Errorf("docker compose: %w", err)
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

const projectLabel = "com.docker.compose.project"

// docker runs one docker command through exec; nil means os/exec.
func docker(ctx context.Context, ex ExecFunc, args ...string) ([]byte, error) {
	if ex == nil {
		ex = osExec
	}
	out, err := ex(ctx, nil, "docker", args...)
	if err != nil {
		return nil, classify(out, err)
	}
	return out, nil
}

func fields(out []byte) []string {
	return strings.Fields(string(out))
}

// Leftovers returns the IDs of the containers (running or not) and the names
// of the volumes that belong to the Compose project. An empty result proves
// the project has no state left from an earlier run.
func Leftovers(ctx context.Context, ex ExecFunc, project string) ([]string, error) {
	if project == "" {
		return nil, errors.New("compose: project name is empty")
	}
	filter := "label=" + projectLabel + "=" + project
	var all []string
	for _, args := range [][]string{
		{"ps", "-aq", "--filter", filter},
		{"volume", "ls", "-q", "--filter", filter},
	} {
		out, err := docker(ctx, ex, args...)
		if err != nil {
			return nil, err
		}
		all = append(all, fields(out)...)
	}
	return all, nil
}

// ServiceImages maps each service of the project to the ID of the image its
// container actually runs. It reads the container's own image ID, not the tag
// the container was created from: a tag that was rebuilt since then points
// at a different image.
func ServiceImages(ctx context.Context, ex ExecFunc, project string) (map[string]string, error) {
	out, err := docker(ctx, ex, "ps", "-a", "--filter", "label="+projectLabel+"="+project,
		"--format", `{{.Label "com.docker.compose.service"}} {{.ID}}`)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		img, err := docker(ctx, ex, "inspect", "--type", "container", "--format", "{{.Image}}", f[1])
		if err != nil {
			return nil, err
		}
		if id := strings.TrimSpace(string(img)); id != "" {
			ids[f[0]] = id
		}
	}
	return ids, nil
}

// ImageInfo is what `docker image inspect` says about one image.
type ImageInfo struct {
	ID     string
	Digest string // RepoDigests[0], or "" when the image has none
	Labels map[string]string
}

// Reference is the digest when the image has one, otherwise the image ID.
func (i ImageInfo) Reference() string {
	if i.Digest != "" {
		return i.Digest
	}
	return i.ID
}

// InspectImage runs `docker image inspect ref`.
func InspectImage(ctx context.Context, ex ExecFunc, ref string) (ImageInfo, error) {
	out, err := docker(ctx, ex, "image", "inspect", ref)
	if err != nil {
		return ImageInfo{}, err
	}
	var parsed []struct {
		ID          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
		Config      struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || len(parsed) == 0 {
		return ImageInfo{}, fmt.Errorf("docker image inspect %s: unreadable output", ref)
	}
	info := ImageInfo{ID: parsed[0].ID, Labels: parsed[0].Config.Labels}
	if len(parsed[0].RepoDigests) > 0 {
		info.Digest = parsed[0].RepoDigests[0]
	}
	return info, nil
}

// ImageID runs `docker image inspect --format '{{.Id}}' ref`.
func ImageID(ctx context.Context, ex ExecFunc, ref string) (string, error) {
	out, err := docker(ctx, ex, "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// DockerVersion returns the version of the Docker server.
func DockerVersion(ctx context.Context, ex ExecFunc) (string, error) {
	out, err := docker(ctx, ex, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
