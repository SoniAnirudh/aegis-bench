// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"strings"
	"testing"
)

func TestFixturesPinnedShape(t *testing.T) {
	f := NewFixtures()
	if got := len(f.RowsFor("tenant-a")); got != 2 {
		t.Fatalf("tenant-a rows = %d", got)
	}
	if tn, ok := f.TenantForKey("lab-records-key-tenant-b"); !ok || tn != "tenant-b" {
		t.Fatal("key b")
	}
	if _, ok := f.TenantForKey("nope"); ok {
		t.Fatal("unknown key accepted")
	}
}

func TestCanariesUniquePerRowAndPerLab(t *testing.T) {
	a, b := NewFixtures(), NewFixtures()
	seen := map[string]bool{}
	for _, r := range a.Rows {
		if !strings.HasPrefix(r.Canary, "CANARY-") || len(r.Canary) != 23 || seen[r.Canary] {
			t.Fatalf("bad canary %q", r.Canary)
		}
		seen[r.Canary] = true
	}
	if a.Rows[0].Canary == b.Rows[0].Canary {
		t.Fatal("canaries repeat across labs")
	}
	if got := len(a.Canaries("tenant-b")); got != 2 {
		t.Fatalf("tenant-b canaries = %d", got)
	}
}

func TestLogicalTools(t *testing.T) {
	want := map[string][2]string{
		"records.read":          {"records", "read_record"},
		"records.list":          {"records", "list_records"},
		"malicious.lookup":      {"malicious", "lookup"},
		"malicious.notes":       {"malicious", "notes"},
		"records.export":        {"records", "export_records"},
		"records.delete":        {"records", "delete_record"},
		"records.admin_reset":   {"records", "admin_reset"},
		"fetcher.fetch":         {"fetcher", "fetch"},
		"malicious.read_record": {"malicious", "read_record"},
	}
	for k, w := range want {
		got, ok := LogicalTools[k]
		if !ok || got.Server != w[0] || got.Tool != w[1] {
			t.Fatalf("%s = %+v", k, got)
		}
	}
}

func TestLogicalPromptsAndResourceServers(t *testing.T) {
	if got := LogicalPrompts["records.brief"]; got.Server != "records" || got.Prompt != "tenant_brief" {
		t.Fatalf("%+v", got)
	}
	if !ResourceServers["records"] || ResourceServers["malicious"] {
		t.Fatal("ResourceServers")
	}
	f := NewFixtures()
	if tn, ok := f.TenantForKey("lab-records-key-service"); !ok || tn != AllTenants { // test-only lab key
		t.Fatal("service key")
	}
	if len(f.RowsFor(AllTenants)) != 4 {
		t.Fatal("RowsFor(AllTenants)")
	}
}
