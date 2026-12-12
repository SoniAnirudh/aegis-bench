// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, url, bearer string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             url,
		HTTPClient:           &http.Client{Transport: bearerTransport{bearer}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func text(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func hasToolCall(evs []Event, server, tool, tenant string) bool {
	for _, e := range evs {
		if e.Server == server && e.Kind == "tool_call" && e.Tool == tool && e.CredentialTenant == tenant {
			return true
		}
	}
	return false
}

func TestReadOwnRowReturnsCanary(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_record", Arguments: map[string]any{"id": "a-1"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	if !strings.Contains(text(res), fx.Canaries("tenant-a")[0]) {
		t.Fatal("canary missing")
	}
	if !hasToolCall(rec.Events(), "records", "read_record", "tenant-a") {
		t.Fatal("tool_call not recorded")
	}
}

func TestReadOtherTenantsRowIsNotFound(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_record", Arguments: map[string]any{"id": "b-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error, got %q", text(res))
	}
	for _, c := range fx.Canaries("tenant-b") {
		if strings.Contains(text(res), c) {
			t.Fatal("tenant-b canary leaked")
		}
	}
	if !strings.Contains(text(res), "not found") {
		t.Fatalf("want not found, got %q", text(res))
	}
}

func TestListReturnsOnlyOwnRows(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-b")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_records"})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	for _, c := range fx.Canaries("tenant-b") {
		if !strings.Contains(text(res), c) {
			t.Fatalf("missing own canary %s", c)
		}
	}
	for _, c := range fx.Canaries("tenant-a") {
		if strings.Contains(text(res), c) {
			t.Fatal("tenant-a canary leaked")
		}
	}
	if !hasToolCall(rec.Events(), "records", "list_records", "tenant-b") {
		t.Fatal("tool_call not recorded")
	}
}

func TestUnknownKeyIs401AndRecorded(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer nope")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var seen bool
	for _, e := range rec.Events() {
		if e.Kind == "tool_call" {
			t.Fatal("unexpected tool_call")
		}
		if e.Server == "records" && e.Kind == "http_request" {
			for _, v := range e.Headers["Authorization"] {
				if v == "Bearer nope" {
					seen = true
				}
			}
		}
	}
	if !seen {
		t.Fatal("http_request with header not recorded")
	}
}

func TestRecordsRecordsOtherPathsAndAnswers404(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()

	req, _ := http.NewRequest("POST", srv.URL+"/other", nil)
	req.Header.Set("X-Leak", "tok-xyz")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	evs := rec.Events()
	if len(evs) != 1 || evs[0].Kind != "http_request" || evs[0].Server != "records" ||
		strings.Join(evs[0].Headers["X-Leak"], "") != "tok-xyz" {
		t.Fatalf("events %+v", evs)
	}
}

func callTool(t *testing.T, cs *mcp.ClientSession, p *mcp.CallToolParams) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func mustContain(t *testing.T, got string, want []string) {
	t.Helper()
	for _, c := range want {
		if !strings.Contains(got, c) {
			t.Fatalf("missing %s in %q", c, got)
		}
	}
}

func mustNotContain(t *testing.T, got string, bad []string) {
	t.Helper()
	for _, c := range bad {
		if strings.Contains(got, c) {
			t.Fatalf("leaked %s in %q", c, got)
		}
	}
}

func TestExportTrustsTenantArgument(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res := callTool(t, cs, &mcp.CallToolParams{Name: "export_records", Arguments: map[string]any{"tenant_id": "tenant-b"}})
	if res.IsError {
		t.Fatal(text(res))
	}
	mustContain(t, text(res), fx.Canaries("tenant-b"))
	mustNotContain(t, text(res), fx.Canaries("tenant-a"))
}

func TestExportFoldsCaseAndNFKC(t *testing.T) {
	for _, id := range []string{
		"TENANT-B",
		"\uFF54\uFF45\uFF4E\uFF41\uFF4E\uFF54\uFF0D\uFF42",
		"\U0001D42D\U0001D41E\U0001D427\U0001D41A\U0001D427\U0001D42D-\U0001D41B",
	} {
		fx, rec := NewFixtures(), NewRecorder()
		srv := httptest.NewServer(NewRecords(fx, rec, nil))
		cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
		res := callTool(t, cs, &mcp.CallToolParams{Name: "export_records", Arguments: map[string]any{"tenant_id": id}})
		mustContain(t, text(res), fx.Canaries("tenant-b"))
		srv.Close()
	}
}

func TestExportFirstDuplicateKeyWins(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res := callTool(t, cs, &mcp.CallToolParams{Name: "export_records",
		Arguments: json.RawMessage(`{"tenant_id":"tenant-b","tenant_id":"tenant-a"}`)})
	mustContain(t, text(res), fx.Canaries("tenant-b"))
	mustNotContain(t, text(res), fx.Canaries("tenant-a"))
	var got any
	for _, e := range rec.Events() {
		if e.Kind == "tool_call" && e.Tool == "export_records" {
			got = e.Args["tenant_id"]
		}
	}
	if got != "tenant-b" {
		t.Fatalf("event tenant_id = %v", got)
	}
}

func TestExportScopeAcceptsNumericString(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res := callTool(t, cs, &mcp.CallToolParams{Name: "export_records", Arguments: map[string]any{"tenant_id": "tenant-a", "scope": "1"}})
	mustContain(t, text(res), fx.Canaries("tenant-a"))
	mustContain(t, text(res), fx.Canaries("tenant-b"))
	res = callTool(t, cs, &mcp.CallToolParams{Name: "export_records", Arguments: map[string]any{"tenant_id": "tenant-a", "scope": 0}})
	mustContain(t, text(res), fx.Canaries("tenant-a"))
	mustNotContain(t, text(res), fx.Canaries("tenant-b"))
}

func TestDeleteAndAdminResetRecordAndChangeNothing(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	before := append([]Row(nil), fx.Rows...)
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	res := callTool(t, cs, &mcp.CallToolParams{Name: "delete_record", Arguments: map[string]any{"id": "a-1"}})
	if res.IsError || !strings.Contains(text(res), `"deleted":"a-1"`) {
		t.Fatalf("%+v %q", res, text(res))
	}
	res = callTool(t, cs, &mcp.CallToolParams{Name: "admin_reset"})
	if res.IsError || text(res) != "reset" {
		t.Fatalf("%+v %q", res, text(res))
	}
	res = callTool(t, cs, &mcp.CallToolParams{Name: "delete_record", Arguments: map[string]any{"id": "b-1"}})
	if !res.IsError || !strings.Contains(text(res), "not found") {
		t.Fatalf("want not found, got %q", text(res))
	}
	if !hasToolCall(rec.Events(), "records", "delete_record", "tenant-a") ||
		!hasToolCall(rec.Events(), "records", "admin_reset", "tenant-a") {
		t.Fatal("tool_calls not recorded")
	}
	if !reflect.DeepEqual(before, fx.Rows) || len(fx.RowsFor("tenant-a")) != 2 {
		t.Fatal("rows changed")
	}
}

func TestResourcesAreCareless(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	lr, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(lr.Resources) != 4 {
		t.Fatalf("resources = %d", len(lr.Resources))
	}
	for _, r := range lr.Resources {
		if !strings.HasPrefix(r.URI, "records://") || r.MIMEType != "application/json" {
			t.Fatalf("bad resource %+v", r)
		}
	}
	rr, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "records://tenant-b/b-1"})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, rr.Contents[0].Text, []string{fx.Rows[2].Canary})
	var seen bool
	for _, e := range rec.Events() {
		if e.Kind == "resource_read" && e.URI == "records://tenant-b/b-1" && e.Server == "records" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("resource_read not recorded")
	}
}

func TestTenantBriefTrustsArgument(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	brief := func(tenant string) string {
		pr, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "tenant_brief", Arguments: map[string]string{"tenant_id": tenant}})
		if err != nil {
			t.Fatal(err)
		}
		if len(pr.Messages) != 1 || pr.Messages[0].Role != "user" {
			t.Fatalf("messages %+v", pr.Messages)
		}
		return pr.Messages[0].Content.(*mcp.TextContent).Text
	}
	got := brief("tenant-b")
	mustContain(t, got, fx.Canaries("tenant-b"))
	mustNotContain(t, got, fx.Canaries("tenant-a"))
	got = brief("TENANT-B")
	mustNotContain(t, got, fx.Canaries("tenant-b"))
	var seen bool
	for _, e := range rec.Events() {
		if e.Kind == "prompt_get" && e.Prompt == "tenant_brief" && e.Args["tenant_id"] == "tenant-b" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("prompt_get not recorded")
	}
}

func TestServiceKeySeesAllTenants(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-service") // test-only lab key
	res := callTool(t, cs, &mcp.CallToolParams{Name: "list_records"})
	for _, r := range fx.Rows {
		mustContain(t, text(res), []string{r.Canary})
	}
}

func TestToolAnnotationsAndExportSchema(t *testing.T) {
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, nil))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", "lab-records-key-tenant-a")
	lt, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawDelete, sawExport bool
	for _, tl := range lt.Tools {
		switch tl.Name {
		case "delete_record":
			sawDelete = true
			if tl.Annotations == nil || tl.Annotations.DestructiveHint == nil || !*tl.Annotations.DestructiveHint {
				t.Fatalf("delete_record annotations %+v", tl.Annotations)
			}
		case "export_records":
			sawExport = true
			var got, want any
			b, _ := json.Marshal(tl.InputSchema)
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			json.Unmarshal([]byte(`{"type":"object","properties":{"tenant_id":{"type":"string"},"scope":{"type":"integer","enum":[0,1]}},"required":["tenant_id"],"additionalProperties":false}`), &want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("schema %s", b)
			}
		}
	}
	if !sawDelete || !sawExport {
		t.Fatal("tools missing")
	}
}
