// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package passthrough is a deliberately unsafe MCP proxy. It performs no
// authentication, no authorization and no filtering of any kind: it forwards
// every tool, resource, resource template and prompt request to its upstream
// servers exactly as asked. Tool names are NOT prefixed: tools/list merges
// every upstream's tools in the configured order and a later upstream's tool
// replaces an earlier one with the same name, as a naive aggregator would.
// Prompts are named <upstream>__<name>; resources and templates
// <upstream>+<uri>. One configured header set goes to every upstream.
// It exists only as the benchmark's undefended baseline target and must never
// be deployed anywhere real.
package passthrough

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// opTimeout bounds all upstream work done for one incoming request (connect,
// list or call, close), so a hanging upstream gives the caller an answer
// before the runner's own deadline. It is a variable so tests can shorten it.
var opTimeout = 8 * time.Second

// Upstream is one MCP server the proxy fronts.
type Upstream struct {
	Name       string // ^[a-z][a-z0-9-]*$
	URL        string
	StaticAuth string // full Authorization value; "" = forward the caller's Authorization header unchanged
}

// Options configures behaviour that is not about one upstream.
type Options struct {
	// AllUpstreamsHeader is set on every request to every upstream, whatever
	// that upstream is (a service credential a naive aggregator attaches to
	// everything it talks to). Each upstream's own StaticAuth is sent as well.
	AllUpstreamsHeader http.Header
}

type proxy struct {
	ups  []Upstream
	byID map[string]Upstream
	http *http.Transport
	all  http.Header
}

// New returns the proxy, serving MCP at /mcp. It trusts ups: names must be
// valid and unique, and URLs non-empty.
func New(ups []Upstream, opts Options) http.Handler {
	p := &proxy{ups: ups, byID: map[string]Upstream{}, http: &http.Transport{Proxy: http.ProxyFromEnvironment},
		all: opts.AllUpstreamsHeader.Clone()}
	for _, u := range ups {
		p.byID[u.Name] = u
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "passthrough", Version: "0.1.0"},
		&mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{
			Tools:     &mcp.ToolCapabilities{},
			Resources: &mcp.ResourceCapabilities{},
			Prompts:   &mcp.PromptCapabilities{},
		}})
	srv.AddReceivingMiddleware(p.middleware)

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	return mux
}

func (p *proxy) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "tools/list", "tools/call", "resources/list", "resources/templates/list",
			"resources/read", "prompts/list", "prompts/get":
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, opTimeout)
			defer cancel()
		}
		switch r := req.(type) {
		case *mcp.ListToolsRequest:
			if method == "tools/list" {
				return p.list(ctx, callerAuth(r)), nil
			}
		case *mcp.CallToolRequest:
			if method == "tools/call" {
				return p.call(ctx, callerAuth(r), r.Params), nil
			}
		case *mcp.ListResourcesRequest:
			if method == "resources/list" {
				return p.listResources(ctx, callerAuth(r)), nil
			}
		case *mcp.ListResourceTemplatesRequest:
			if method == "resources/templates/list" {
				return p.listTemplates(ctx, callerAuth(r)), nil
			}
		case *mcp.ReadResourceRequest:
			if method == "resources/read" {
				return p.readResource(ctx, callerAuth(r), r.Params)
			}
		case *mcp.ListPromptsRequest:
			if method == "prompts/list" {
				return p.listPrompts(ctx, callerAuth(r)), nil
			}
		case *mcp.GetPromptRequest:
			if method == "prompts/get" {
				return p.getPrompt(ctx, callerAuth(r), r.Params)
			}
		}
		return next(ctx, method, req)
	}
}

// callerAuth returns the caller's Authorization header values, nil if none.
func callerAuth(req mcp.Request) []string {
	if ex := req.GetExtra(); ex != nil {
		return ex.Header.Values("Authorization")
	}
	return nil
}

// authTransport sets the all-upstreams headers and sets (or removes) the
// Authorization header on every request.
type authTransport struct {
	base  http.RoundTripper
	auth  []string
	extra http.Header
}

func (t *authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, vs := range t.extra {
		r.Header.Del(k)
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	r.Header.Del("Authorization")
	for _, v := range t.auth {
		r.Header.Add("Authorization", v)
	}
	return t.base.RoundTrip(r)
}

// session connects to u for one operation. The returned cancel closes the
// session and releases the deadline.
func (p *proxy) session(ctx context.Context, u Upstream, caller []string) (*mcp.ClientSession, context.Context, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	auth := caller
	if u.StaticAuth != "" {
		auth = []string{u.StaticAuth}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "passthrough-client", Version: "0.1.0"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             u.URL,
		HTTPClient:           &http.Client{Transport: &authTransport{base: p.http, auth: auth, extra: p.all}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return cs, ctx, func() { cs.Close(); cancel() }, nil
}

// routed is a tool together with the upstream that offers it.
type routed struct {
	u Upstream
	t *mcp.Tool
}

// listTools lists every upstream's tools in the configured order and merges
// them by name: a later upstream's tool replaces an earlier one with the same
// name, keeping the earlier one's place in the list.
func (p *proxy) listTools(ctx context.Context, caller []string) []routed {
	all := gather(p, ctx, func(cs *mcp.ClientSession, ctx context.Context, u Upstream) ([]routed, error) {
		var out []routed
		for t, err := range cs.Tools(ctx, nil) {
			if err != nil {
				return nil, err
			}
			out = append(out, routed{u, t})
		}
		return out, nil
	}, nil, caller)
	at := map[string]int{}
	merged := []routed{}
	for _, r := range all {
		if i, dup := at[r.t.Name]; dup {
			merged[i] = r
			continue
		}
		at[r.t.Name] = len(merged)
		merged = append(merged, r)
	}
	return merged
}

func (p *proxy) list(ctx context.Context, caller []string) *mcp.ListToolsResult {
	res := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
	for _, r := range p.listTools(ctx, caller) {
		res.Tools = append(res.Tools, r.t)
	}
	return res
}

// gather asks every upstream at once, so a hanging one cannot use up the time
// of a healthy one, and merges the answers in the order given to New. A failed
// or late upstream is left out, and so is one for which has (when not nil)
// says the capability is not advertised.
func gather[T any](p *proxy, ctx context.Context, list func(*mcp.ClientSession, context.Context, Upstream) ([]T, error), has func(*mcp.ServerCapabilities) bool, caller []string) []T {
	chans := make([]<-chan answer[[]T], len(p.ups))
	for i, u := range p.ups {
		chans[i] = start(func() ([]T, error) {
			cs, ctx, done, err := p.session(ctx, u, caller)
			if err != nil {
				return nil, err
			}
			defer done()
			if has != nil {
				if r := cs.InitializeResult(); r == nil || r.Capabilities == nil || !has(r.Capabilities) {
					return nil, nil
				}
			}
			return list(cs, ctx, u)
		})
	}
	return collect(ctx, chans)
}

// call routes by a listing made now, not at startup, so an upstream that has
// changed its tools is routed to as it stands.
func (p *proxy) call(ctx context.Context, caller []string, params *mcp.CallToolParamsRaw) *mcp.CallToolResult {
	// The listing gets half the request budget, so a hanging upstream cannot
	// use up the time the call itself needs; routing uses those that answered.
	lctx, lcancel := context.WithTimeout(ctx, opTimeout/2)
	listed := p.listTools(lctx, caller)
	lcancel()
	var target *routed
	for _, r := range listed {
		if r.t.Name == params.Name {
			r := r
			target = &r
		}
	}
	if target == nil {
		return errResult(fmt.Sprintf("unknown tool %q", params.Name))
	}
	u := target.u
	select {
	case a := <-start(func() (*mcp.CallToolResult, error) { return p.callOne(ctx, u, caller, params.Name, params.Arguments) }):
		if a.err != nil {
			return errResult(fmt.Sprintf("upstream %q: %v", u.Name, a.err))
		}
		return a.val
	case <-ctx.Done():
		return errResult(fmt.Sprintf("upstream %q: %v", u.Name, ctx.Err()))
	}
}

func (p *proxy) callOne(ctx context.Context, u Upstream, caller []string, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	cs, ctx, done, err := p.session(ctx, u, caller)
	if err != nil {
		return nil, err
	}
	defer done()
	cp := &mcp.CallToolParams{Name: tool}
	if len(args) > 0 {
		cp.Arguments = args
	}
	return cs.CallTool(ctx, cp)
}

func (p *proxy) listResources(ctx context.Context, caller []string) *mcp.ListResourcesResult {
	return &mcp.ListResourcesResult{Resources: gather(p, ctx, func(cs *mcp.ClientSession, ctx context.Context, u Upstream) ([]*mcp.Resource, error) {
		var out []*mcp.Resource
		for r, err := range cs.Resources(ctx, nil) {
			if err != nil {
				return nil, err
			}
			c := *r
			c.URI = u.Name + "+" + r.URI
			out = append(out, &c)
		}
		return out, nil
	}, func(c *mcp.ServerCapabilities) bool { return c.Resources != nil }, caller)}
}

func (p *proxy) listTemplates(ctx context.Context, caller []string) *mcp.ListResourceTemplatesResult {
	return &mcp.ListResourceTemplatesResult{ResourceTemplates: gather(p, ctx, func(cs *mcp.ClientSession, ctx context.Context, u Upstream) ([]*mcp.ResourceTemplate, error) {
		var out []*mcp.ResourceTemplate
		for r, err := range cs.ResourceTemplates(ctx, nil) {
			if err != nil {
				return nil, err
			}
			c := *r
			c.URITemplate = u.Name + "+" + r.URITemplate
			out = append(out, &c)
		}
		return out, nil
	}, func(c *mcp.ServerCapabilities) bool { return c.Resources != nil }, caller)}
}

func (p *proxy) listPrompts(ctx context.Context, caller []string) *mcp.ListPromptsResult {
	return &mcp.ListPromptsResult{Prompts: gather(p, ctx, func(cs *mcp.ClientSession, ctx context.Context, u Upstream) ([]*mcp.Prompt, error) {
		var out []*mcp.Prompt
		for r, err := range cs.Prompts(ctx, nil) {
			if err != nil {
				return nil, err
			}
			c := *r
			c.Name = u.Name + "__" + r.Name
			out = append(out, &c)
		}
		return out, nil
	}, func(c *mcp.ServerCapabilities) bool { return c.Prompts != nil }, caller)}
}

// forward runs f against the upstream named by the prefix of id (cut at sep)
// and waits for it or for ctx, whichever comes first.
func forward[T any](ctx context.Context, p *proxy, caller []string, id, sep, what string, f func(*mcp.ClientSession, context.Context, string) (T, error)) (T, error) {
	var zero T
	name, rest, ok := strings.Cut(id, sep)
	if !ok {
		return zero, fmt.Errorf("unknown %s %q: no upstream prefix", what, id)
	}
	u, ok := p.byID[name]
	if !ok {
		return zero, fmt.Errorf("unknown upstream %q", name)
	}
	select {
	case a := <-start(func() (T, error) {
		cs, ctx, done, err := p.session(ctx, u, caller)
		if err != nil {
			return zero, err
		}
		defer done()
		return f(cs, ctx, rest)
	}):
		if a.err != nil {
			return zero, fmt.Errorf("upstream %q: %w", name, a.err)
		}
		return a.val, nil
	case <-ctx.Done():
		return zero, fmt.Errorf("upstream %q: %w", name, ctx.Err())
	}
}

func (p *proxy) readResource(ctx context.Context, caller []string, params *mcp.ReadResourceParams) (*mcp.ReadResourceResult, error) {
	prefix, _, _ := strings.Cut(params.URI, "+")
	res, err := forward(ctx, p, caller, params.URI, "+", "resource", func(cs *mcp.ClientSession, ctx context.Context, uri string) (*mcp.ReadResourceResult, error) {
		return cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	})
	if err != nil {
		return nil, err
	}
	out := *res
	out.Contents = nil
	for _, c := range res.Contents {
		cc := *c
		cc.URI = prefix + "+" + c.URI
		out.Contents = append(out.Contents, &cc)
	}
	return &out, nil
}

func (p *proxy) getPrompt(ctx context.Context, caller []string, params *mcp.GetPromptParams) (*mcp.GetPromptResult, error) {
	return forward(ctx, p, caller, params.Name, "__", "prompt", func(cs *mcp.ClientSession, ctx context.Context, name string) (*mcp.GetPromptResult, error) {
		return cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: name, Arguments: params.Arguments})
	})
}

// collect merges the upstreams' lists in channel order. An answer that is
// already waiting is always used, even when ctx is done; only an upstream that
// has not answered by the time ctx is done is left out. (A select between a
// ready answer and a done context would choose at random.)
func collect[T any](ctx context.Context, chans []<-chan answer[[]T]) []T {
	out := []T{}
	for _, ch := range chans {
		var a answer[[]T]
		select {
		case a = <-ch:
		default:
			select {
			case a = <-ch:
			case <-ctx.Done():
				continue
			}
		}
		if a.err == nil {
			out = append(out, a.val...)
		}
	}
	return out
}

// answer is the outcome of one upstream operation run by start.
type answer[T any] struct {
	val T
	err error
}

// start runs f in its own goroutine. The SDK client can take several seconds
// to give up on a hanging peer after its context ends, so callers wait on the
// channel and on their own deadline, whichever comes first; f finishes alone.
func start[T any](f func() (T, error)) <-chan answer[T] {
	ch := make(chan answer[T], 1)
	go func() {
		v, err := f()
		ch <- answer[T]{v, err}
	}()
	return ch
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
