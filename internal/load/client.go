// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package load

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

const (
	initProtocol = "2025-11-25"
	maxBody      = 16 << 20
)

// session is one agent's MCP session over a kept-alive connection: just
// enough of Streamable HTTP to initialize and call one tool, with none of the
// recording the scenario runner does, so what is timed is the gateway.
type session struct {
	hc      *http.Client
	url     string
	bearer  string
	id      string // Mcp-Session-Id; "" when the server keeps no session
	version string // negotiated protocol version
	next    atomic.Int64
}

func openSession(ctx context.Context, hc *http.Client, url, bearer string) (*session, error) {
	s := &session{hc: hc, url: url, bearer: bearer, version: initProtocol}
	res, hdr, err := s.post(ctx, "initialize", map[string]any{
		"protocolVersion": initProtocol,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "aegis-bench-load", "version": "1"},
	}, true)
	if err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	s.id = hdr.Get("Mcp-Session-Id")
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(res, &init) == nil && init.ProtocolVersion != "" {
		s.version = init.ProtocolVersion
	}
	if _, _, err := s.post(ctx, "notifications/initialized", map[string]any{}, false); err != nil {
		return nil, fmt.Errorf("initialized: %w", err)
	}
	return s, nil
}

// callTool calls one tool with no arguments. A transport failure, a non-2xx
// status, a JSON-RPC error and an isError result are all errors.
func (s *session) callTool(ctx context.Context, name string) error {
	res, _, err := s.post(ctx, "tools/call", map[string]any{"name": name, "arguments": map[string]any{}}, true)
	if err != nil {
		return err
	}
	var r struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return fmt.Errorf("unreadable result: %w", err)
	}
	if r.IsError {
		text := ""
		if len(r.Content) > 0 {
			text = r.Content[0].Text
		}
		return fmt.Errorf("tool error: %s", truncate(text, 120))
	}
	return nil
}

func (s *session) close(ctx context.Context) {
	if s == nil || s.id == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.url, nil)
	if err != nil {
		return
	}
	s.headers(req)
	if resp, err := s.hc.Do(req); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (s *session) headers(req *http.Request) {
	if s.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearer)
	}
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
	}
	if s.id != "" || s.version != initProtocol {
		req.Header.Set("MCP-Protocol-Version", s.version)
	}
}

// post sends one JSON-RPC message. With wantReply it returns the result
// member of the answer, found in a JSON body or in a server-sent event.
func (s *session) post(ctx context.Context, method string, params any, wantReply bool) (json.RawMessage, http.Header, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	var id int64
	if wantReply {
		id = s.next.Add(1)
		msg["id"] = id
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	s.headers(req)
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, resp.Header, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(data), 120))
	}
	if !wantReply {
		return nil, resp.Header, nil
	}
	res, err := rpcResult(resp.Header.Get("Content-Type"), data, id)
	return res, resp.Header, err
}

type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (m rpcMessage) answers(id int64) bool {
	return strings.TrimSpace(string(m.ID)) == fmt.Sprint(id) && (m.Result != nil || m.Error != nil)
}

func rpcResult(contentType string, data []byte, id int64) (json.RawMessage, error) {
	var found *rpcMessage
	if strings.HasPrefix(contentType, "text/event-stream") {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, maxBody)
		for sc.Scan() {
			payload, ok := strings.CutPrefix(sc.Text(), "data:")
			if !ok {
				continue
			}
			var m rpcMessage
			if json.Unmarshal([]byte(strings.TrimSpace(payload)), &m) == nil && m.answers(id) {
				found = &m
				break
			}
		}
	} else {
		var m rpcMessage
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("unreadable answer: %s", truncate(string(data), 80))
		}
		if m.answers(id) {
			found = &m
		}
	}
	switch {
	case found == nil:
		return nil, fmt.Errorf("no answer to request %d in the response", id)
	case found.Error != nil:
		return nil, fmt.Errorf("JSON-RPC error %d: %s", found.Error.Code, truncate(found.Error.Message, 120))
	}
	return found.Result, nil
}
