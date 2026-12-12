// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthzReportsVersion(t *testing.T) {
	idp, _ := NewIDP("http://idp.lab:9000")
	srv := httptest.NewServer(NewControl(idp, NewFixtures(), NewRecorder()))
	defer srv.Close()
	resp, body := get(t, srv.URL+"/healthz")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var h struct{ Status, Version string }
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatal(err)
	}
	if h.Status != "ok" || h.Version != Version {
		t.Fatalf("%+v", h)
	}
}

func TestResetCallsResetters(t *testing.T) {
	idp, _ := NewIDP("http://idp.test")
	var n int
	srv := httptest.NewServer(NewControl(idp, NewFixtures(), NewRecorder(), func() { n++ }, func() { n++ }))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/reset", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || n != 2 {
		t.Fatalf("status %d, resetters run %d", resp.StatusCode, n)
	}
}
