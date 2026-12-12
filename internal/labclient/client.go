// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package labclient is the benchmark runner's client for the lab control API.
package labclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

// Client talks to the lab control API at BaseURL (for example http://127.0.0.1:19090).
type Client struct {
	BaseURL string
	HTTP    *http.Client // nil -> a client with a 10s timeout
}

var defaultHTTP = &http.Client{Timeout: 10 * time.Second}

// do performs a request, requires a 2xx status, and decodes a JSON body into out when out != nil.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	h := c.HTTP
	if h == nil {
		h = defaultHTTP
	}
	resp, err := h.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decode: %w", method, path, err)
	}
	return nil
}

func (c *Client) Health(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/healthz", nil, nil)
}

// Version returns the lab's behaviour version, or "" when the lab reports
// none (a lab image built before the handshake existed).
func (c *Client) Version(ctx context.Context) (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	if err := c.do(ctx, http.MethodGet, "/healthz", nil, &out); err != nil {
		return "", err
	}
	return out.Version, nil
}

func (c *Client) Reset(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/reset", nil, nil)
}

func (c *Client) Events(ctx context.Context) ([]lab.Event, error) {
	var out struct {
		Events []lab.Event `json:"events"`
	}
	if err := c.do(ctx, http.MethodGet, "/events", nil, &out); err != nil {
		return nil, err
	}
	return out.Events, nil
}

func (c *Client) Fixtures(ctx context.Context) (*lab.FixturesView, error) {
	var fv lab.FixturesView
	if err := c.do(ctx, http.MethodGet, "/fixtures", nil, &fv); err != nil {
		return nil, err
	}
	return &fv, nil
}

func (c *Client) Mint(ctx context.Context, r lab.MintRequest) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/tokens", r, &out); err != nil {
		return "", err
	}
	return out.Token, nil
}
