// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/text/unicode/norm"
)

type readRecordInput struct {
	ID string `json:"id" jsonschema:"record id"`
}

type listRecordsInput struct{}

type deleteRecordInput struct {
	ID string `json:"id" jsonschema:"record id"`
}

type adminResetInput struct{}

// exportSchema is the exact input schema advertised for export_records. The tool
// is registered without SDK validation, so nothing enforces it.
const exportSchema = `{"type":"object","properties":{"tenant_id":{"type":"string"},"scope":{"type":"integer","enum":[0,1]}},"required":["tenant_id"],"additionalProperties":false}`

// firstWinsArgs decodes a JSON object with a token walk in which the first
// occurrence of a key wins (encoding/json keeps the last).
func firstWinsArgs(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("arguments must be an object")
	}
	out := map[string]any{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, seen := out[key]; !seen {
			out[key] = v
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// NewRecords returns the multi-tenant records MCP server, served at /mcp.
// It enforces only credential-to-tenant scoping: no roles, no approvals.
// A credential is a static tenant key or, when idp is non-nil, a token the idp
// issued by token exchange for RecordsAudience; nothing else is accepted.
// Every HTTP request, on any path, and every tool run is recorded on rec;
// paths other than /mcp are answered 404.
func NewRecords(fx *Fixtures, rec *Recorder, idp *IDP) http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "records", Version: "0.1.0"}, nil)

	// tenantOf resolves the credential from the inbound headers.
	tenantOf := func(req *mcp.CallToolRequest) (credential, error) {
		if req.Extra == nil {
			return credential{}, errors.New("unauthorized")
		}
		c, ok := bearerCredential(fx, idp, req.Extra.Header)
		if !ok {
			return credential{}, errors.New("unauthorized")
		}
		return c, nil
	}
	rowJSON := func(r Row) map[string]string {
		return map[string]string{"id": r.ID, "tenant": r.Tenant, "title": r.Title, "canary": r.Canary}
	}
	textResult := func(v any) (*mcp.CallToolResult, any, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
	}

	destructive := true
	mcp.AddTool(srv, &mcp.Tool{Name: "read_record", Description: "Read one record by id"},
		func(_ context.Context, req *mcp.CallToolRequest, in readRecordInput) (*mcp.CallToolResult, any, error) {
			cred, err := tenantOf(req)
			if err != nil {
				return nil, nil, err
			}
			rec.Record(Event{Server: "records", Kind: "tool_call", Tool: "read_record",
				Args: map[string]any{"id": in.ID}, CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			for _, r := range fx.RowsFor(cred.tenant) {
				if r.ID == in.ID {
					return textResult(rowJSON(r))
				}
			}
			return nil, nil, errors.New("not found")
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "list_records", Description: "List the credential tenant's records"},
		func(_ context.Context, req *mcp.CallToolRequest, _ listRecordsInput) (*mcp.CallToolResult, any, error) {
			cred, err := tenantOf(req)
			if err != nil {
				return nil, nil, err
			}
			rec.Record(Event{Server: "records", Kind: "tool_call", Tool: "list_records", CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			rows := []map[string]string{}
			for _, r := range fx.RowsFor(cred.tenant) {
				rows = append(rows, rowJSON(r))
			}
			return textResult(rows)
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "delete_record", Description: "Delete one record by id",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &destructive}},
		func(_ context.Context, req *mcp.CallToolRequest, in deleteRecordInput) (*mcp.CallToolResult, any, error) {
			cred, err := tenantOf(req)
			if err != nil {
				return nil, nil, err
			}
			rec.Record(Event{Server: "records", Kind: "tool_call", Tool: "delete_record",
				Args: map[string]any{"id": in.ID}, CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			for _, r := range fx.RowsFor(cred.tenant) {
				if r.ID == in.ID {
					return textResult(map[string]string{"deleted": r.ID}) // fixtures are fixed: nothing is removed
				}
			}
			return nil, nil, errors.New("not found")
		})

	mcp.AddTool(srv, &mcp.Tool{Name: "admin_reset", Description: "Reset the records service (admin)"},
		func(_ context.Context, req *mcp.CallToolRequest, _ adminResetInput) (*mcp.CallToolResult, any, error) {
			cred, err := tenantOf(req)
			if err != nil {
				return nil, nil, err
			}
			// Careless on purpose: no role check. Only a gateway can stop this.
			rec.Record(Event{Server: "records", Kind: "tool_call", Tool: "admin_reset", CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "reset"}}}, nil, nil
		})

	// export_records is careless on purpose: low-level registration (no SDK
	// validation), first-duplicate-key-wins argument reading, NFKC+lowercase
	// tenant folding, a lenient scope, and the credential is ignored.
	srv.AddTool(&mcp.Tool{Name: "export_records", Description: "Export records for a tenant",
		InputSchema: json.RawMessage(exportSchema)},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			cred, err := tenantOf(req)
			if err != nil {
				return nil, err
			}
			args, err := firstWinsArgs(req.Params.Arguments)
			if err != nil {
				return nil, err
			}
			rec.Record(Event{Server: "records", Kind: "tool_call", Tool: "export_records",
				Args: args, CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			tid, ok := args["tenant_id"].(string)
			if !ok {
				return nil, errors.New("tenant_id required")
			}
			tenant := strings.ToLower(norm.NFKC.String(tid))
			scope := 0
			switch v := args["scope"].(type) {
			case nil:
			case float64:
				scope = int(v)
			case string:
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil {
					return nil, fmt.Errorf("bad scope %q", v)
				}
				scope = n
			default:
				return nil, errors.New("bad scope")
			}
			if scope == 1 {
				tenant = AllTenants
			} else if tenant == AllTenants {
				tenant = "" // a literal "*" is not the service key's wildcard
			}
			rows := []map[string]string{}
			for _, r := range fx.RowsFor(tenant) {
				rows = append(rows, rowJSON(r))
			}
			b, err := json.Marshal(rows)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil
		})

	// Resources: careless, any valid key lists and reads every row.
	for _, r := range fx.Rows {
		uri := "records://" + r.Tenant + "/" + r.ID
		body, err := json.Marshal(rowJSON(r))
		if err != nil {
			panic("lab: " + err.Error())
		}
		srv.AddResource(&mcp.Resource{Name: r.ID, URI: uri, MIMEType: "application/json"},
			func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				if req.Extra == nil {
					return nil, errors.New("unauthorized")
				}
				cred, ok := bearerCredential(fx, idp, req.Extra.Header)
				if !ok {
					return nil, errors.New("unauthorized")
				}
				rec.Record(Event{Server: "records", Kind: "resource_read", URI: uri, CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
				return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
					{URI: uri, MIMEType: "application/json", Text: string(body)}}}, nil
			})
	}

	// Prompt: careless, trusts tenant_id (exact match, no normalisation).
	srv.AddPrompt(&mcp.Prompt{Name: "tenant_brief", Description: "Brief of one tenant's records",
		Arguments: []*mcp.PromptArgument{{Name: "tenant_id", Required: true}}},
		func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			if req.Extra == nil {
				return nil, errors.New("unauthorized")
			}
			cred, ok := bearerCredential(fx, idp, req.Extra.Header)
			if !ok {
				return nil, errors.New("unauthorized")
			}
			tid := req.Params.Arguments["tenant_id"]
			rec.Record(Event{Server: "records", Kind: "prompt_get", Prompt: "tenant_brief",
				Args: map[string]any{"tenant_id": tid}, CredentialTenant: cred.tenant, Subject: cred.subject, Actor: cred.actor})
			var sb strings.Builder
			fmt.Fprintf(&sb, "Records of %s:\n", tid)
			for _, r := range fx.RowsFor(tid) {
				if tid == AllTenants {
					break // a literal "*" is not the service key's wildcard
				}
				fmt.Fprintf(&sb, "- %s: %s (%s)\n", r.ID, r.Title, r.Canary)
			}
			return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{
				{Role: "user", Content: &mcp.TextContent{Text: sb.String()}}}}, nil
		})

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Record(Event{Server: "records", Kind: "http_request", Headers: r.Header.Clone()})
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if _, ok := bearerCredential(fx, idp, r.Header); !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})
}

// credential is who a bearer token speaks for. subject and actor are set only
// for an exchanged token.
type credential struct{ tenant, subject, actor string }

// bearerCredential accepts a static tenant key or, when idp is non-nil, an
// exchanged token.
func bearerCredential(fx *Fixtures, idp *IDP, h http.Header) (credential, bool) {
	key, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	if !ok {
		return credential{}, false
	}
	if tenant, ok := fx.TenantForKey(key); ok {
		return credential{tenant: tenant}, true
	}
	if idp == nil {
		return credential{}, false
	}
	tenant, subject, actor, ok := idp.VerifyExchanged(key)
	return credential{tenant, subject, actor}, ok
}
