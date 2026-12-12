// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package labclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

var ctx = context.Background()

func TestClientRoundTrip(t *testing.T) {
	idp, _ := lab.NewIDP("http://idp.lab:9000")
	fx, rec := lab.NewFixtures(), lab.NewRecorder()
	srv := httptest.NewServer(lab.NewControl(idp, fx, rec))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
	tok, err := c.Mint(ctx, lab.MintRequest{Subject: "alice", Tenant: "tenant-a", Audience: []string{"x"}})
	if err != nil || strings.Count(tok, ".") != 2 {
		t.Fatalf("%v %q", err, tok)
	}
	rec.Record(lab.Event{Server: "records", Kind: "tool_call", Tool: "read_record"})
	ev, err := c.Events(ctx)
	if err != nil || len(ev) != 1 || ev[0].Tool != "read_record" {
		t.Fatalf("%v %+v", err, ev)
	}
	if err := c.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	ev, err = c.Events(ctx)
	if err != nil || len(ev) != 0 {
		t.Fatalf("reset: %v %+v", err, ev)
	}
	fv, err := c.Fixtures(ctx)
	if err != nil || len(fv.Tenants["tenant-a"].Rows) != 2 {
		t.Fatalf("%v %+v", err, fv)
	}
}

func TestClientErrorsOnNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", 500)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	_, e1 := c.Events(ctx)
	_, e2 := c.Fixtures(ctx)
	_, e3 := c.Mint(ctx, lab.MintRequest{})
	for i, err := range []error{c.Health(ctx), c.Reset(ctx), e1, e2, e3} {
		if err == nil || !strings.Contains(err.Error(), "500") {
			t.Errorf("method %d: %v", i, err)
		}
	}
}

func TestClientVersion(t *testing.T) {
	for body, want := range map[string]string{
		`{"status":"ok"}`:               "",
		`{"status":"ok","version":"9"}`: "9",
	} {
		body := body
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		got, err := (&Client{BaseURL: srv.URL}).Version(ctx)
		srv.Close()
		if err != nil || got != want {
			t.Fatalf("%s: got %q, %v; want %q", body, got, err, want)
		}
	}
}
