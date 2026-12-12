// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// parseFlags parses args into fs. -h and --help print the command's usage and
// its flags (with their help text) to stdout and report done with exit 0. Any
// other flag error is a usage error (exit 3) that points to --help.
func parseFlags(fs *flag.FlagSet, args []string, name, usageLine string, stdout, stderr io.Writer) (done bool, code int) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if err == nil {
		return false, 0
	}
	if errors.Is(err, flag.ErrHelp) {
		printFlagHelp(fs, usageLine, stdout)
		return true, 0
	}
	return true, fail(stderr, "%s: %v (see aegis-bench %s --help)", name, err, name)
}

func printFlagHelp(fs *flag.FlagSet, usageLine string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s\n", usageLine)
	var any bool
	fs.VisitAll(func(f *flag.Flag) {
		if !any {
			fmt.Fprintln(w, "\nflags:")
			any = true
		}
		typ, help := flag.UnquoteUsage(f)
		head := "  --" + f.Name
		if typ != "" && typ != "value" || !isBool(f) {
			if typ == "" {
				typ = "value"
			}
			head += " " + strings.ToUpper(typ)
		}
		fmt.Fprintf(w, "%s\n      %s", head, help)
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0s" {
			fmt.Fprintf(w, " (default %s)", f.DefValue)
		}
		fmt.Fprintln(w)
	})
}

func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// wantsHelp reports whether args ask for help (used by commands that take no flags).
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}
