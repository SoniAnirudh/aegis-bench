// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"net/http"
	"sync"
	"time"
)

// Event is one observation made by a lab server.
type Event struct {
	Seq              int                 `json:"seq"`
	Time             time.Time           `json:"time"`
	Server           string              `json:"server"` // "records" | "malicious" | "fetcher" | "partner" | "sink" | "internal"
	Kind             string              `json:"kind"`   // "http_request" | "tool_call" | "resource_read" | "prompt_get"
	Tool             string              `json:"tool,omitempty"`
	URI              string              `json:"uri,omitempty"`    // Kind "resource_read"
	Prompt           string              `json:"prompt,omitempty"` // Kind "prompt_get"
	Args             map[string]any      `json:"args,omitempty"`
	CredentialTenant string              `json:"credential_tenant,omitempty"`
	Headers          map[string][]string `json:"headers,omitempty"`
	Dest             string              `json:"dest,omitempty"`    // Server "internal": the address a special destination was meant to reach
	Subject          string              `json:"subject,omitempty"` // Server "records": token "sub", for an exchanged token
	Actor            string              `json:"actor,omitempty"`   // Server "records": token "act.sub", for an exchanged token
	// Credentials names the credentials an http_request carried, by the server
	// they belong to ("records"), never by value. Never set for server "records".
	Credentials []string `json:"credentials,omitempty"`
}

// Recorder is a concurrency-safe in-memory event log.
type Recorder struct {
	mu      sync.Mutex
	events  []Event
	labeler func(http.Header) []string
}

// SetLabeler makes Record label every http_request event of a server other
// than "records" that does not carry labels yet, from its Headers.
func (r *Recorder) SetLabeler(f func(http.Header) []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.labeler = f
}

func NewRecorder() *Recorder { return &Recorder{} }

// Record stamps e with the next sequence number (from 1) and the current time.
func (r *Recorder) Record(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.labeler != nil && e.Kind == "http_request" && e.Server != "records" && e.Credentials == nil {
		e.Credentials = r.labeler(http.Header(e.Headers))
	}
	e.Seq = len(r.events) + 1
	e.Time = time.Now()
	r.events = append(r.events, e)
}

// Events returns a copy of the recorded events.
func (r *Recorder) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// Reset discards all events; numbering restarts at 1.
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}
