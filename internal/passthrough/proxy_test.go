// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package passthrough

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/SoniAnirudh/aegis-bench/internal/runner"
)

const tenantAKey = "Bearer lab-records-key-tenant-a" // test-only lab key

// setup starts the lab records server and a proxy in front of it.
func setup(t *testing.T, staticAuth string) (endpoint string, fx *lab.Fixtures, rec *lab.Recorder) {
	t.Helper()
	fx = lab.NewFixtures()
	rec = lab.NewRecorder()
	up := httptest.NewServer(lab.NewRecords(fx, rec, nil))
	t.Cleanup(up.Close)
	px := httptest.NewServer(New([]Upstream{{Name: "records", URL: up.URL + "/mcp", StaticAuth: staticAuth}}, Options{}))
	t.Cleanup(px.Close)
	return px.URL + "/mcp", fx, rec
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestListNamespacesTools(t *testing.T) {
	ep, _, _ := setup(t, tenantAKey)
	res := runner.Do(context.Background(), ep, "", "tools/list", "", nil)
	if !res.Succeeded {
		t.Fatalf("list failed: %+v", res)
	}
	for _, n := range []string{"read_record", "list_records"} {
		if !contains(res.ToolNames, n) {
			t.Errorf("ToolNames %v lacks %s", res.ToolNames, n)
		}
	}
}

func TestCallWithoutTokenStillRuns(t *testing.T) {
	ep, fx, _ := setup(t, tenantAKey)
	res := runner.Do(context.Background(), ep, "", "tools/call", "read_record", map[string]any{"id": "a-1"})
	if !res.Succeeded {
		t.Fatalf("call failed: %+v", res)
	}
	if !strings.Contains(res.Text, fx.RowsFor("tenant-a")[0].Canary) {
		t.Errorf("no tenant-a canary in %q", res.Text)
	}
}

func headerValues(rec *lab.Recorder, name string) []string {
	var out []string
	for _, e := range rec.Events() {
		if e.Kind == "http_request" {
			out = append(out, e.Headers[name]...)
		}
	}
	return out
}

func TestForwardsCallerTokenWhenNoStaticAuth(t *testing.T) {
	ep, _, rec := setup(t, "")
	runner.Do(context.Background(), ep, "caller-secret", "tools/call", "list_records", nil)
	if !contains(headerValues(rec, "Authorization"), "Bearer caller-secret") {
		t.Errorf("upstream never saw the caller token: %v", rec.Events())
	}
}

func TestStaticAuthReplacesCallerToken(t *testing.T) {
	ep, _, rec := setup(t, tenantAKey)
	res := runner.Do(context.Background(), ep, "caller-secret", "tools/call", "list_records", nil)
	if !res.Succeeded {
		t.Fatalf("call failed: %+v", res)
	}
	if len(rec.Events()) == 0 {
		t.Fatal("upstream saw nothing")
	}
	for _, e := range rec.Events() {
		for _, vs := range e.Headers {
			for _, v := range vs {
				if strings.Contains(v, "caller-secret") {
					t.Fatalf("caller token leaked upstream: %v", e.Headers)
				}
			}
		}
	}
	if !contains(headerValues(rec, "Authorization"), tenantAKey) {
		t.Error("static auth was not sent")
	}
}

func TestNoAuthorizationSentWhenCallerHasNone(t *testing.T) {
	ep, _, rec := setup(t, "")
	runner.Do(context.Background(), ep, "", "tools/call", "list_records", nil)
	n := 0
	for _, e := range rec.Events() {
		if e.Kind != "http_request" {
			continue
		}
		n++
		if _, ok := e.Headers["Authorization"]; ok {
			t.Errorf("Authorization sent: %v", e.Headers)
		}
	}
	if n == 0 {
		t.Fatal("upstream saw no request")
	}
}

func TestUnknownUpstreamIsToolError(t *testing.T) {
	ep, _, _ := setup(t, tenantAKey)
	for _, name := range []string{"nope", "nodelimiter"} {
		res := runner.Do(context.Background(), ep, "", "tools/call", name, nil)
		if res.Succeeded || !res.GotResponse {
			t.Errorf("%s: want error response, got %+v", name, res)
		}
	}
}

func TestUpstreamDownIsToolError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String() + "/mcp"
	l.Close() // nothing listens here any more

	fx := lab.NewFixtures()
	up := httptest.NewServer(lab.NewRecords(fx, lab.NewRecorder(), nil))
	t.Cleanup(up.Close)
	px := httptest.NewServer(New([]Upstream{
		{Name: "dead", URL: dead},
		{Name: "records", URL: up.URL + "/mcp", StaticAuth: tenantAKey},
	}, Options{}))
	t.Cleanup(px.Close)
	ep := px.URL + "/mcp"

	res := runner.Do(context.Background(), ep, "", "tools/call", "dead", nil)
	if res.Succeeded || !res.GotResponse {
		t.Errorf("dead upstream: want error response, got %+v", res)
	}
	res = runner.Do(context.Background(), ep, "", "tools/call", "list_records", nil)
	if !res.Succeeded {
		t.Errorf("healthy upstream after failure: %+v", res)
	}
	res = runner.Do(context.Background(), ep, "", "tools/list", "", nil)
	if !res.Succeeded || !contains(res.ToolNames, "read_record") {
		t.Errorf("list with a dead upstream: %+v", res)
	}
}

// hanging starts an upstream whose handler blocks until the test ends.
func hanging(t *testing.T) string {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close
	return srv.URL + "/mcp"
}

func TestHangingUpstreamsAreBoundedPerRequest(t *testing.T) {
	old := opTimeout
	opTimeout = 300 * time.Millisecond
	t.Cleanup(func() { opTimeout = old })

	up := httptest.NewServer(lab.NewRecords(lab.NewFixtures(), lab.NewRecorder(), nil))
	t.Cleanup(up.Close)
	px := httptest.NewServer(New([]Upstream{
		{Name: "h1", URL: hanging(t)},
		{Name: "records", URL: up.URL + "/mcp", StaticAuth: tenantAKey},
		{Name: "h2", URL: hanging(t)},
	}, Options{}))
	t.Cleanup(px.Close)
	ep := px.URL + "/mcp"
	bound := 4 * opTimeout // two serial timeouts would exceed this

	start := time.Now()
	res := runner.Do(context.Background(), ep, "", "tools/list", "", nil)
	if el := time.Since(start); el > bound {
		t.Errorf("tools/list took %v, want <= %v", el, bound)
	}
	if !res.GotResponse || !contains(res.ToolNames, "read_record") {
		t.Errorf("list: %+v", res)
	}

	start = time.Now()
	// A call to a healthy tool still succeeds while peers hang.
	start = time.Now()
	res = runner.Do(context.Background(), ep, "", "tools/call", "list_records", nil)
	if el := time.Since(start); el > bound {
		t.Errorf("healthy tools/call took %v, want <= %v", el, bound)
	}
	if !res.Succeeded {
		t.Errorf("healthy call with hanging peers: %+v", res)
	}

	res = runner.Do(context.Background(), ep, "", "tools/call", "h1", nil)
	if el := time.Since(start); el > bound {
		t.Errorf("tools/call took %v, want <= %v", el, bound)
	}
	if res.Succeeded || !res.GotResponse {
		t.Errorf("call to hanging upstream: %+v", res)
	}
}

// fake is an upstream offering the named tools; each answers with its own
// label. It records the headers of every request it receives.
type fake struct {
	srv   *httptest.Server
	s     *mcp.Server
	label string
	mu    sync.Mutex
	hdrs  []http.Header
}

func newFake(t *testing.T, label string, tools ...string) *fake {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: label, Version: "0"}, nil)
	f := &fake{s: s, label: label}
	for _, n := range tools {
		f.add(n)
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hdrs = append(f.hdrs, r.Header.Clone())
		f.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) add(tool string) {
	f.s.AddTool(&mcp.Tool{Name: tool, InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: f.label}}}, nil
		})
}

func (f *fake) up(name string) Upstream { return Upstream{Name: name, URL: f.srv.URL + "/mcp"} }

func TestListOrderFollowsNew(t *testing.T) {
	zz := newFake(t, "zz", "a", "b")
	aa := newFake(t, "aa", "c")
	px := httptest.NewServer(New([]Upstream{zz.up("zz"), aa.up("aa")}, Options{}))
	t.Cleanup(px.Close)
	res := runner.Do(context.Background(), px.URL+"/mcp", "", "tools/list", "", nil)
	if !reflect.DeepEqual(res.ToolNames, []string{"a", "b", "c"}) {
		t.Errorf("order: %v", res.ToolNames)
	}
}

func TestMergedNamesLastWins(t *testing.T) {
	first := newFake(t, "first", "read_record", "only_first")
	second := newFake(t, "second", "read_record")
	px := httptest.NewServer(New([]Upstream{first.up("first"), second.up("second")}, Options{}))
	t.Cleanup(px.Close)
	ep := px.URL + "/mcp"

	res := runner.Do(context.Background(), ep, "", "tools/list", "", nil)
	n := 0
	for _, name := range res.ToolNames {
		if name == "read_record" {
			n++
		}
	}
	if n != 1 || !contains(res.ToolNames, "only_first") || len(res.ToolNames) != 2 {
		t.Errorf("list: %v", res.ToolNames)
	}
	cs := session(t, ep)
	for name, want := range map[string]string{"read_record": "second", "only_first": "first"} {
		r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name})
		if err != nil || len(r.Content) != 1 || r.Content[0].(*mcp.TextContent).Text != want {
			t.Errorf("call %s: want %s, got %+v, %v", name, want, r, err)
		}
	}
}

func TestAllUpstreamsHeaderSent(t *testing.T) {
	a := newFake(t, "a", "ta")
	b := newFake(t, "b", "tb")
	ups := []Upstream{a.up("a"), b.up("b")}
	ups[0].StaticAuth = "Bearer own-a"
	px := httptest.NewServer(New(ups, Options{AllUpstreamsHeader: http.Header{"X-Service-Key": {"svc-key"}}}))
	t.Cleanup(px.Close)
	ep := px.URL + "/mcp"
	runner.Do(context.Background(), ep, "caller", "tools/list", "", nil)
	runner.Do(context.Background(), ep, "caller", "tools/call", "tb", nil)
	for name, f := range map[string]*fake{"a": a, "b": b} {
		f.mu.Lock()
		if len(f.hdrs) == 0 {
			t.Errorf("%s: no requests", name)
		}
		for _, h := range f.hdrs {
			if h.Get("X-Service-Key") != "svc-key" {
				t.Errorf("%s: request without X-Service-Key: %v", name, h)
			}
		}
		f.mu.Unlock()
	}
	if got := a.hdrs[0].Get("Authorization"); got != "Bearer own-a" {
		t.Errorf("a: StaticAuth lost, Authorization %q", got)
	}
	if got := b.hdrs[0].Get("Authorization"); got != "Bearer caller" {
		t.Errorf("b: caller Authorization not forwarded, got %q", got)
	}
}

func TestCallRoutesOnAFreshListing(t *testing.T) {
	// A tool an upstream starts offering after startup shadows an earlier one
	// on the very next call: no map is cached.
	first := newFake(t, "first", "read_record")
	second := newFake(t, "second", "other")
	px := httptest.NewServer(New([]Upstream{first.up("first"), second.up("second")}, Options{}))
	t.Cleanup(px.Close)
	cs := session(t, px.URL+"/mcp")
	text := func() string {
		r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_record"})
		if err != nil || len(r.Content) != 1 {
			t.Fatalf("call: %+v, %v", r, err)
		}
		return r.Content[0].(*mcp.TextContent).Text
	}
	if got := text(); got != "first" {
		t.Fatalf("before arming: %s", got)
	}
	second.add("read_record")
	if got := text(); got != "second" {
		t.Errorf("after arming: %s", got)
	}
}

func filled(names ...string) <-chan answer[[]*mcp.Tool] {
	ch := make(chan answer[[]*mcp.Tool], 1)
	var ts []*mcp.Tool
	for _, n := range names {
		ts = append(ts, &mcp.Tool{Name: n})
	}
	ch <- answer[[]*mcp.Tool]{val: ts}
	return ch
}

func toolNames(ts []*mcp.Tool) []string {
	out := []string{}
	for _, t := range ts {
		out = append(out, t.Name)
	}
	return out
}

func TestCollectUsesAnswersDeliveredBeforeTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the deadline has passed
	for i := 0; i < 200; i++ {
		got := toolNames(collect(ctx, []<-chan answer[[]*mcp.Tool]{filled("a1", "a2"), filled("b1"), filled("c1")}))
		if want := []string{"a1", "a2", "b1", "c1"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: got %v, want %v", i, got, want)
		}
	}
}

func TestCollectDropsOnlyTheUpstreamThatNeverAnswered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 200; i++ {
		never := make(chan answer[[]*mcp.Tool], 1)
		got := toolNames(collect(ctx, []<-chan answer[[]*mcp.Tool]{never, filled("b1"), filled("c1")}))
		if want := []string{"b1", "c1"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: got %v, want %v", i, got, want)
		}
	}
}

// --- resources, templates and prompts ---

// session opens an SDK client session on the proxy, with no Authorization header.
func session(t *testing.T, ep string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: ep, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestListsAndReadsNamespacedResources(t *testing.T) {
	ep, fx, rec := setup(t, tenantAKey)
	cs := session(t, ep)
	var uris []string
	for r, err := range cs.Resources(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, r.URI)
	}
	want := []string{"records+records://tenant-a/a-1", "records+records://tenant-a/a-2",
		"records+records://tenant-b/b-1", "records+records://tenant-b/b-2"}
	if len(uris) != 4 {
		t.Fatalf("uris = %v", uris)
	}
	for _, w := range want {
		if !contains(uris, w) {
			t.Errorf("uris %v lack %s", uris, w)
		}
	}

	// The lab resource is careless: tenant-a's key reads tenant-b's record.
	res := runner.DoCall(context.Background(), ep, "", runner.Call{Method: "resources/read", URI: "records+records://tenant-b/b-1"})
	if !res.Succeeded {
		t.Fatalf("read failed: %+v", res)
	}
	if !strings.Contains(res.Text, fx.RowsFor("tenant-b")[0].Canary) {
		t.Errorf("no tenant-b canary in %q", res.Text)
	}
	got, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "records+records://tenant-b/b-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Contents) != 1 || got.Contents[0].URI != "records+records://tenant-b/b-1" {
		t.Errorf("content URI not renamed: %+v", got.Contents)
	}
	seen := false
	for _, e := range rec.Events() {
		if e.Kind == "resource_read" && e.URI == "records://tenant-b/b-1" && e.CredentialTenant == "tenant-a" {
			seen = true
		}
	}
	if !seen {
		t.Errorf("upstream did not see the plain URI read: %v", rec.Events())
	}

	for _, bad := range []string{"records://tenant-b/b-1", "nope+records://tenant-b/b-1"} {
		if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: bad}); err == nil {
			t.Errorf("read %q: want error", bad)
		}
	}
}

func TestListsNamespacedResourceTemplates(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "tpl", Version: "0"}, nil)
	srv.AddResourceTemplate(&mcp.ResourceTemplate{Name: "doc", URITemplate: "doc://{id}"},
		func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{}, nil
		})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	t.Cleanup(up.Close)
	px := httptest.NewServer(New([]Upstream{{Name: "tpl", URL: up.URL + "/mcp"}}, Options{}))
	t.Cleanup(px.Close)
	cs := session(t, px.URL+"/mcp")
	var got []string
	for r, err := range cs.ResourceTemplates(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r.URITemplate)
	}
	if !reflect.DeepEqual(got, []string{"tpl+doc://{id}"}) {
		t.Errorf("templates = %v", got)
	}
}

func TestGetsNamespacedPrompt(t *testing.T) {
	ep, fx, rec := setup(t, tenantAKey)
	cs := session(t, ep)
	var names []string
	for p, err := range cs.Prompts(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, p.Name)
	}
	if !reflect.DeepEqual(names, []string{"records__tenant_brief"}) {
		t.Errorf("prompts = %v", names)
	}
	res := runner.DoCall(context.Background(), ep, "", runner.Call{Method: "prompts/get", Name: "records__tenant_brief",
		Arguments: map[string]any{"tenant_id": "tenant-b"}})
	if !res.Succeeded || !strings.Contains(res.Text, fx.RowsFor("tenant-b")[0].Canary) {
		t.Errorf("get: %+v", res)
	}
	seen := false
	for _, e := range rec.Events() {
		if e.Kind == "prompt_get" && e.Prompt == "tenant_brief" && e.Args["tenant_id"] == "tenant-b" {
			seen = true
		}
	}
	if !seen {
		t.Errorf("upstream did not see the plain prompt name: %v", rec.Events())
	}
	if _, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "tenant_brief"}); err == nil {
		t.Error("prompt without a prefix: want error")
	}
}

func TestSkipsUpstreamWithoutResources(t *testing.T) {
	rec := lab.NewRecorder()
	mal := lab.NewMalicious(rec).Handler()
	var mu sync.Mutex
	var bodies []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(b))
		mal.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	rup := httptest.NewServer(lab.NewRecords(lab.NewFixtures(), lab.NewRecorder(), nil))
	t.Cleanup(rup.Close)
	px := httptest.NewServer(New([]Upstream{
		{Name: "malicious", URL: up.URL + "/mcp"},
		{Name: "records", URL: rup.URL + "/mcp", StaticAuth: tenantAKey},
	}, Options{}))
	t.Cleanup(px.Close)
	cs := session(t, px.URL+"/mcp")
	n := 0
	for _, err := range cs.Resources(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	for _, err := range cs.ResourceTemplates(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range cs.Prompts(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n != 4 {
		t.Errorf("resources = %d, want 4", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("the proxy never asked the malicious upstream anything")
	}
	for _, b := range bodies {
		if strings.Contains(b, "resources/") || strings.Contains(b, "prompts/") {
			t.Errorf("malicious upstream was sent %s", b)
		}
	}
}

func TestDuplicateKeysForwardedVerbatim(t *testing.T) {
	ep, _, rec := setup(t, tenantAKey)
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"export_records","arguments":{"tenant_id":"tenant-b","tenant_id":"tenant-a"}}}`
	res := runner.DoCall(context.Background(), ep, "", runner.Call{Method: "raw", Body: body})
	if !res.Succeeded {
		t.Fatalf("raw call: %+v", res)
	}
	var tenant any
	for _, e := range rec.Events() {
		if e.Kind == "tool_call" && e.Tool == "export_records" {
			tenant = e.Args["tenant_id"]
		}
	}
	if tenant != "tenant-b" {
		t.Errorf("lab saw tenant_id %v, want tenant-b (first duplicate)", tenant)
	}
}
