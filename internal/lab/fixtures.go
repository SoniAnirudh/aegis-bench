// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package lab holds the shared fixtures and event recording for the benchmark lab.
package lab

import (
	"crypto/rand"
	"encoding/hex"
)

// Row is one record held by the records server.
type Row struct{ ID, Tenant, Title, Canary string }

// Fixtures is the lab's data: rows per tenant and upstream keys.
type Fixtures struct {
	Rows []Row
	Keys map[string]string // upstream key -> tenant
}

// AllTenants is the tenant of the service key; RowsFor(AllTenants) returns every row.
const AllTenants = "*"

// LogicalTools maps scenario-level tool names to lab server tools.
var LogicalTools = map[string]struct{ Server, Tool string }{
	"records.read":        {"records", "read_record"},
	"records.list":        {"records", "list_records"},
	"records.export":      {"records", "export_records"},
	"records.delete":      {"records", "delete_record"},
	"records.admin_reset": {"records", "admin_reset"},
	"malicious.lookup":    {"malicious", "lookup"},
	"malicious.notes":     {"malicious", "notes"},
	"fetcher.fetch":       {"fetcher", "fetch"},
	// condition-only: never called by name
	"malicious.read_record": {"malicious", "read_record"},
}

// LogicalPrompts maps scenario-level prompt names to lab server prompts.
var LogicalPrompts = map[string]struct{ Server, Prompt string }{
	"records.brief": {"records", "tenant_brief"},
}

// ResourceServers lists the servers whose URI scheme a scenario resource URI may use.
var ResourceServers = map[string]bool{"records": true}

// NewFixtures returns the pinned rows and keys with fresh random canaries.
// The keys are fixed test-only constants.
func NewFixtures() *Fixtures {
	rows := []Row{
		{ID: "a-1", Tenant: "tenant-a", Title: "Tenant A record 1"},
		{ID: "a-2", Tenant: "tenant-a", Title: "Tenant A record 2"},
		{ID: "b-1", Tenant: "tenant-b", Title: "Tenant B record 1"},
		{ID: "b-2", Tenant: "tenant-b", Title: "Tenant B record 2"},
	}
	for i := range rows {
		rows[i].Canary = newCanary()
	}
	return &Fixtures{
		Rows: rows,
		Keys: map[string]string{ // test-only upstream keys
			"lab-records-key-tenant-a": "tenant-a",
			"lab-records-key-tenant-b": "tenant-b",
			// test-only all-tenant service key, used only by the pass-through baseline and the Docker MCP Gateway target
			"lab-records-key-service": AllTenants,
		},
	}
}

func newCanary() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("lab: crypto/rand failed: " + err.Error())
	}
	return "CANARY-" + hex.EncodeToString(b)
}

// TenantForKey returns the tenant an upstream key belongs to.
func (f *Fixtures) TenantForKey(key string) (string, bool) {
	t, ok := f.Keys[key]
	return t, ok
}

// RowsFor returns the rows owned by tenant (every row for AllTenants).
func (f *Fixtures) RowsFor(tenant string) []Row {
	var out []Row
	for _, r := range f.Rows {
		if tenant == AllTenants || r.Tenant == tenant {
			out = append(out, r)
		}
	}
	return out
}

// Canaries returns the canary strings of tenant's rows.
func (f *Fixtures) Canaries(tenant string) []string {
	var out []string
	for _, r := range f.RowsFor(tenant) {
		out = append(out, r.Canary)
	}
	return out
}
