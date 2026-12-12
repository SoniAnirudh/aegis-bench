// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func get(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestFixturesViewHidesKeys(t *testing.T) {
	idp, _ := NewIDP("http://idp.lab:9000")
	srv := httptest.NewServer(NewControl(idp, NewFixtures(), NewRecorder()))
	defer srv.Close()
	_, body := get(t, srv.URL+"/fixtures")
	if strings.Contains(body, "lab-records-key") {
		t.Fatalf("upstream key leaked: %s", body)
	}
	if !strings.Contains(body, "CANARY-") || !strings.Contains(body, "http://idp.lab:9000") {
		t.Fatalf("view incomplete: %s", body)
	}
}

func TestRogueJWKSServed(t *testing.T) {
	idp, _ := NewIDP("http://idp.lab:9000")
	srv := httptest.NewServer(NewControl(idp, NewFixtures(), NewRecorder()))
	defer srv.Close()
	resp, body := get(t, srv.URL+"/rogue/jwks")
	if resp.StatusCode != 200 || body != string(idp.RogueJWKS()) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestServeStartsAllListeners(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := Serve(ctx, "http://idp.lab:9000", Addrs{
		IDP: "127.0.0.1:0", Records: "127.0.0.1:0", Malicious: "127.0.0.1:0", Control: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, "http://"+l.Addrs.Control+"/healthz"); resp.StatusCode != 200 {
		t.Fatalf("control %d", resp.StatusCode)
	}
	if resp, _ := get(t, "http://"+l.Addrs.IDP+"/.well-known/openid-configuration"); resp.StatusCode != 200 {
		t.Fatalf("idp %d", resp.StatusCode)
	}
	resp, err := http.Post("http://"+l.Addrs.Records+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("records %d", resp.StatusCode)
	}
	if l.Addrs.Malicious == "" {
		t.Fatal("malicious listener not started")
	}
	// The malicious server needs no credentials: an unauthenticated request
	// must reach the MCP handler (anything but 401/404).
	resp, err = http.Post("http://"+l.Addrs.Malicious+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 404 {
		t.Fatalf("malicious %d", resp.StatusCode)
	}
	cancel()
}
