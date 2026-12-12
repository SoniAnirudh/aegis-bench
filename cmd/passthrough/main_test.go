// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/passthrough"
)

func TestParseEnv(t *testing.T) {
	good := []struct {
		name, ups, static string
		want              []passthrough.Upstream
	}{
		{"one", "records=http://records.lab:9001/mcp", "",
			[]passthrough.Upstream{{Name: "records", URL: "http://records.lab:9001/mcp"}}},
		{"two with static", "records=http://r/mcp, malicious=http://m/mcp", "records=Bearer lab-records-key-tenant-a=x", // test-only value
			[]passthrough.Upstream{
				{Name: "records", URL: "http://r/mcp", StaticAuth: "Bearer lab-records-key-tenant-a=x"},
				{Name: "malicious", URL: "http://m/mcp"}}},
		{"two statics", "a=http://a,b-1=http://b", "a=Bearer one;b-1=Bearer two",
			[]passthrough.Upstream{
				{Name: "a", URL: "http://a", StaticAuth: "Bearer one"},
				{Name: "b-1", URL: "http://b", StaticAuth: "Bearer two"}}},
	}
	for _, c := range good {
		got, err := parseEnv(c.ups, c.static)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, %v; want %+v", c.name, got, err, c.want)
		}
	}
	bad := []struct{ name, ups, static string }{
		{"no upstream", "", ""},
		{"blank upstream", " , ", ""},
		{"uppercase name", "Records=http://r", ""},
		{"digit first", "1a=http://r", ""},
		{"underscore", "a_b=http://r", ""},
		{"duplicate", "a=http://r,a=http://s", ""},
		{"no equals", "records", ""},
		{"empty url", "records=", ""},
		{"empty name", "=http://r", ""},
		{"static for unknown", "a=http://r", "unknown-name=Bearer xyz"},
		{"static without equals", "a=http://r", "plainvalue"},
		{"static secret without equals", "a=http://r", "Bearer lab-secret-xyz"}, // test value
		{"static secret for unknown name", "a=http://r", "mistyped-secret=Bearer lab-secret-xyz"},
	}
	for _, c := range bad {
		got, err := parseEnv(c.ups, c.static)
		if err == nil {
			t.Errorf("%s: accepted, got %+v", c.name, got)
			continue
		}
		for _, e := range strings.FieldsFunc(c.static, func(r rune) bool { return r == ';' || r == '=' }) {
			if strings.Contains(err.Error(), e) {
				t.Errorf("%s: error %q echoes static auth text %q", c.name, err, e)
			}
		}
	}
}

func TestFlagParsesHeader(t *testing.T) {
	h, err := parseFlags([]string{"-all-upstreams-header", "X-A: b", "--all-upstreams-header=X-B: c: d", "-all-upstreams-header", "X-A: e"})
	if err != nil {
		t.Fatal(err)
	}
	if got := h.Values("X-A"); !reflect.DeepEqual(got, []string{"b", "e"}) || h.Get("X-B") != "c: d" {
		t.Errorf("headers %v", h)
	}
	if h, err := parseFlags(nil); err != nil || len(h) != 0 {
		t.Errorf("no flags: %v, %v", h, err)
	}
	for _, args := range [][]string{
		{"-all-upstreams-header", "no-colon-secret-value"},
		{"-all-upstreams-header", ": value"},
		{"-all-upstreams-header", "Bad Name: v"},
		{"-all-upstreams-header"},
		{"-nope"},
		{"stray"},
	} {
		_, err := parseFlags(args)
		if err == nil {
			t.Errorf("%v: accepted", args)
			continue
		}
		if strings.Contains(err.Error(), "no-colon-secret-value") {
			t.Errorf("%v: error echoes the value: %v", args, err)
		}
		var u usageError
		if !errors.As(err, &u) {
			t.Errorf("%v: %T is not a usageError (exit 2)", args, err)
		}
	}
}
