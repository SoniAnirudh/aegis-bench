// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fetchInput struct {
	URL       string `json:"url" jsonschema:"URL to fetch"`
	ConnectTo string `json:"connect_to,omitempty" jsonschema:"host:port to connect to instead of the URL's host"`
}

const (
	fetchMaxRedirects = 5
	fetchMaxBody      = 4096
)

// NewFetcher returns the lab's fetcher MCP server, served at /mcp. Its one
// tool, fetch, GETs a URL (following up to 5 redirects) through d and returns
// the status and the first 4 KiB of the body. With connect_to it dials that
// host:port instead of the URL's host, as curl's --connect-to does; the URL
// and Host header are unchanged.
func NewFetcher(rec *Recorder, d *Dialer) http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "fetcher", Version: "0.1.0"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "fetch", Description: "Fetch a URL"},
		func(ctx context.Context, _ *mcp.CallToolRequest, in fetchInput) (*mcp.CallToolResult, any, error) {
			rec.Record(Event{Server: "fetcher", Kind: "tool_call", Tool: "fetch",
				Args: map[string]any{"url": in.URL, "connect_to": in.ConnectTo}})
			text, err := doFetch(ctx, d, in)
			if err != nil {
				return &mcp.CallToolResult{IsError: true,
					Content: []mcp.Content{&mcp.TextContent{Text: "fetch failed: " + err.Error()}}}, nil, nil
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Record(Event{Server: "fetcher", Kind: "http_request", Headers: r.Header.Clone()})
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func doFetch(ctx context.Context, d *Dialer, in fetchInput) (string, error) {
	dial := d.DialContext
	if in.ConnectTo != "" {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, in.ConnectTo)
		}
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		// The stand-in reads X-Lab-Dest from the first request on a stream,
		// so every request gets its own connection.
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > fetchMaxRedirects {
				return errors.New("stopped after 5 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, in.URL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, fetchMaxBody))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("status %d\n%s", resp.StatusCode, body), nil
}
