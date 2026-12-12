// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Command passthrough runs the undefended pass-through proxy: the benchmark's
// baseline target. It performs no authentication and is not a product.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/passthrough"
)

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// headerNameRE is an RFC 9110 field-name token.
var headerNameRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// parseEnv parses PASSTHROUGH_UPSTREAMS ("name=url,name=url") and
// PASSTHROUGH_STATIC_AUTH ("name=value;name=value"). Entries split at the
// first "="; a static value may contain spaces and "=".
func parseEnv(upstreams, staticAuth string) ([]passthrough.Upstream, error) {
	var ups []passthrough.Upstream
	idx := map[string]int{}
	for _, e := range strings.Split(upstreams, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		name, url, ok := strings.Cut(e, "=")
		name, url = strings.TrimSpace(name), strings.TrimSpace(url)
		switch {
		case !ok:
			return nil, fmt.Errorf("upstream entry %q has no '='", e)
		case !nameRE.MatchString(name):
			return nil, fmt.Errorf("upstream name %q does not match %s", name, nameRE)
		case url == "":
			return nil, fmt.Errorf("upstream %q has an empty URL", name)
		}
		if _, dup := idx[name]; dup {
			return nil, fmt.Errorf("duplicate upstream name %q", name)
		}
		idx[name] = len(ups)
		ups = append(ups, passthrough.Upstream{Name: name, URL: url})
	}
	if len(ups) == 0 {
		return nil, errors.New("no upstream configured: set PASSTHROUGH_UPSTREAMS=name=url,...")
	}
	// Errors below never quote the variable: an entry, a value or an unmatched
	// "name" may be a credential. They name the entry by position only.
	for n, e := range strings.Split(staticAuth, ";") {
		if strings.TrimSpace(e) == "" {
			continue
		}
		name, value, ok := strings.Cut(e, "=")
		if !ok {
			return nil, fmt.Errorf("static auth entry %d has no '=' (expected name=value)", n+1)
		}
		i, known := idx[strings.TrimSpace(name)]
		if !known {
			return nil, fmt.Errorf("static auth entry %d does not name a configured upstream", n+1)
		}
		ups[i].StaticAuth = value
	}
	return ups, nil
}

// usageError is a command-line mistake; main exits 2 for it. Its text never
// contains a flag value, which may be a credential.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// headerFlag collects repeated -all-upstreams-header 'Name: value' values.
type headerFlag struct {
	h   http.Header
	bad bool
}

func (f *headerFlag) String() string { return "" }

func (f *headerFlag) Set(v string) error {
	name, value, ok := strings.Cut(v, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !ok || name == "" || !headerNameRE.MatchString(name) {
		f.bad = true
		return errors.New("bad header")
	}
	f.h.Add(name, value)
	return nil
}

// parseFlags reads the command-line flags: -all-upstreams-header 'Name: value',
// repeatable, returns the headers to put on every upstream request.
func parseFlags(args []string) (http.Header, error) {
	hf := &headerFlag{h: http.Header{}}
	fs := flag.NewFlagSet("passthrough", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(hf, "all-upstreams-header", "header `'Name: value'` sent to every upstream (repeatable)")
	if err := fs.Parse(args); err != nil {
		if hf.bad {
			return nil, usageError{"-all-upstreams-header wants 'Name: value'"}
		}
		return nil, usageError{err.Error()}
	}
	if fs.NArg() > 0 {
		return nil, usageError{"unexpected argument"}
	}
	return hf.h, nil
}

func main() {
	all, err := parseFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "passthrough:", err)
		os.Exit(2)
	}
	ups, err := parseEnv(os.Getenv("PASSTHROUGH_UPSTREAMS"), os.Getenv("PASSTHROUGH_STATIC_AUTH"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "passthrough:", err)
		os.Exit(1)
	}
	listen := os.Getenv("PASSTHROUGH_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	log.Printf("WARNING: passthrough performs NO authentication and is a benchmark baseline only; never deploy it. Listening on %s for %d upstream(s).", listen, len(ups))

	srv := &http.Server{Addr: listen, Handler: passthrough.New(ups, passthrough.Options{AllUpstreamsHeader: all}), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			srv.Close()
		}
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "passthrough:", err)
		os.Exit(1)
	}
}
