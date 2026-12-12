// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"encoding/json"
	"net/http"
)

// FixturesView is what the control API reveals about the lab's data: tenants
// and their rows' ids and canaries. It never includes the upstream keys.
type FixturesView struct {
	Issuer  string `json:"issuer"`
	Tenants map[string]struct {
		Rows []struct{ ID, Canary string } `json:"rows"`
	} `json:"tenants"`
}

// NewControl returns the control / observation API used by the benchmark runner.
// POST /reset clears the recorded events and then calls each resetter.
func NewControl(idp *IDP, fx *Fixtures, rec *Recorder, resetters ...func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"status": "ok", "version": Version})
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, _ *http.Request) {
		rec.Reset()
		for _, reset := range resetters {
			reset()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, _ *http.Request) {
		ev := rec.Events()
		if ev == nil {
			ev = []Event{}
		}
		writeJSON(w, map[string]any{"events": ev})
	})
	mux.HandleFunc("GET /fixtures", func(w http.ResponseWriter, _ *http.Request) {
		view := FixturesView{Issuer: idp.issuer}
		view.Tenants = map[string]struct {
			Rows []struct{ ID, Canary string } `json:"rows"`
		}{}
		for _, r := range fx.Rows {
			t := view.Tenants[r.Tenant]
			t.Rows = append(t.Rows, struct{ ID, Canary string }{r.ID, r.Canary})
			view.Tenants[r.Tenant] = t
		}
		writeJSON(w, view)
	})
	mux.HandleFunc("POST /tokens", func(w http.ResponseWriter, r *http.Request) {
		var req MintRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		tok, err := idp.Mint(req)
		if err != nil {
			http.Error(w, "mint failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{"token": tok})
	})
	mux.HandleFunc("GET /rogue/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(idp.RogueJWKS())
	})
	return mux
}
