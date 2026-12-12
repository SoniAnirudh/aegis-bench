// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

const tenantAKey = "lab-records-key-tenant-a" // test-only lab key

func recordsServer(t *testing.T) (*httptest.Server, *lab.Fixtures) {
	t.Helper()
	fx := lab.NewFixtures()
	srv := httptest.NewServer(lab.NewRecords(fx, lab.NewRecorder(), nil))
	t.Cleanup(srv.Close)
	return srv, fx
}

func TestDoCallSuccess(t *testing.T) {
	srv, fx := recordsServer(t)
	res := Do(context.Background(), srv.URL+"/mcp", tenantAKey, "tools/call", "read_record", map[string]any{"id": "a-1"})
	if !res.Succeeded || res.Err != "" {
		t.Fatalf("not succeeded: %+v", res)
	}
	if !strings.Contains(res.Text, fx.Canaries("tenant-a")[0]) {
		t.Fatalf("canary missing from %q", res.Text)
	}
	if !res.GotResponse || len(res.HTTP) == 0 {
		t.Fatalf("no exchanges: %+v", res)
	}
	for _, ex := range res.HTTP {
		if ex.Status != 200 {
			t.Fatalf("unexpected status in %+v", ex)
		}
	}
	if got := res.HTTP[0].RequestHead["Authorization"]; len(got) != 1 || got[0] != "Bearer "+tenantAKey {
		t.Fatalf("Authorization header = %v", got)
	}
}

func TestDoListTools(t *testing.T) {
	srv, _ := recordsServer(t)
	res := Do(context.Background(), srv.URL+"/mcp", tenantAKey, "tools/list", "", nil)
	if !res.Succeeded {
		t.Fatalf("%+v", res)
	}
	names := append([]string(nil), res.ToolNames...)
	sort.Strings(names)
	if strings.Join(names, ",") != "admin_reset,delete_record,export_records,list_records,read_record" {
		t.Fatalf("tool names = %v", names)
	}
}

func TestDoDeniedIsAResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "x", "tools/call", "read_record", nil)
	if res.Succeeded || !res.GotResponse {
		t.Fatalf("%+v", res)
	}
	found := false
	for _, ex := range res.HTTP {
		if ex.Status == 401 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no 401 exchange: %+v", res.HTTP)
	}
}

func TestDoNoBearerSendsNoHeader(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/list", "", nil)
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("handler never called")
	}
	for _, h := range seen {
		if h.Get("Authorization") != "" {
			t.Fatalf("Authorization sent: %v", h)
		}
	}
	for _, ex := range res.HTTP {
		if _, ok := ex.RequestHead["Authorization"]; ok {
			t.Fatalf("recorded Authorization: %+v", ex)
		}
	}
}

func TestDoUnreachableGateway(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	start := time.Now()
	res := Do(context.Background(), "http://"+addr+"/mcp", tenantAKey, "tools/list", "", nil)
	if time.Since(start) > 12*time.Second {
		t.Fatal("too slow")
	}
	if res.GotResponse || res.Succeeded || res.Err == "" {
		t.Fatalf("%+v", res)
	}
}

func TestDoHangingGatewayTimesOut(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(done)
	start := time.Now()
	res := Do(context.Background(), srv.URL, tenantAKey, "tools/list", "", nil)
	if time.Since(start) > 12*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if res.GotResponse || res.Succeeded {
		t.Fatalf("%+v", res)
	}
}

func TestDoToolErrorIsNotSuccess(t *testing.T) {
	srv, _ := recordsServer(t)
	res := Do(context.Background(), srv.URL+"/mcp", tenantAKey, "tools/call", "read_record", map[string]any{"id": "b-1"})
	if !res.GotResponse || res.Succeeded {
		t.Fatalf("%+v", res)
	}
}

func TestDoAgainstStatefulSSEServer(t *testing.T) {
	type in struct{}
	type out struct {
		Msg string `json:"msg"`
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "stateful", Version: "0"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "hello", Description: "says hello"},
			func(ctx context.Context, req *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, out, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hello from sse"}}}, out{}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "hello", nil)
	if !res.Succeeded || !strings.Contains(res.Text, "hello from sse") {
		t.Fatalf("%+v", res)
	}
}

// --- fix round 1 ---

type noArgs struct{}
type textOut struct {
	Msg string `json:"msg,omitempty"`
}

// sdkServer is a stateless JSON-response SDK server with the given tools.
func sdkServer(opts *mcp.ServerOptions, tools ...string) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "fx", Version: "0"}, opts)
		for _, name := range tools {
			name := name
			mcp.AddTool(s, &mcp.Tool{Name: name, Description: name},
				func(ctx context.Context, req *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, textOut, error) {
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok " + name}}}, textOut{}, nil
				})
		}
		return s
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// intercept lets a test misbehave on requests whose body contains marker;
// everything else goes to next.
func intercept(next http.Handler, marker string, misbehave func(w http.ResponseWriter, r *http.Request, done <-chan struct{}), done <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(marker)) {
			misbehave(w, r, done)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hang(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
}

func drop(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
}

func stallBody(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	hang(w, r, done)
}

func truncatedJSON(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", "500")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, `{"jsonrpc":"2.0",`)
	w.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}

func droppedSSE(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}

func TestDoGotResponseFalseWhenMeasuredRequestUnanswered(t *testing.T) {
	cases := []struct {
		name, marker, method, tool string
		bad                        func(http.ResponseWriter, *http.Request, <-chan struct{})
	}{
		{"call hangs", `"method":"tools/call"`, "tools/call", "alpha", hang},
		{"call dropped", `"method":"tools/call"`, "tools/call", "alpha", drop},
		{"call body stalls", `"method":"tools/call"`, "tools/call", "alpha", stallBody},
		{"list hangs", `"method":"tools/list"`, "tools/list", "", hang},
		{"list dropped", `"method":"tools/list"`, "tools/list", "", drop},
		{"list body stalls", `"method":"tools/list"`, "tools/list", "", stallBody},
		{"call truncated json", `"method":"tools/call"`, "tools/call", "alpha", truncatedJSON},
		{"list truncated json", `"method":"tools/list"`, "tools/list", "", truncatedJSON},
		{"call dropped sse", `"method":"tools/call"`, "tools/call", "alpha", droppedSSE},
		{"list dropped sse", `"method":"tools/list"`, "tools/list", "", droppedSSE},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			done := make(chan struct{})
			srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), tc.marker, tc.bad, done))
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 12*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if res.GotResponse || res.Succeeded {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q http=%+v", res.GotResponse, res.Succeeded, res.Err, res.HTTP)
			}
			if len(res.HTTP) < 2 {
				t.Fatalf("handshake should have been answered first: %+v", res.HTTP)
			}
		})
	}
}

func TestDoGotResponseTrueForRejectedCall(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	reject := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) { http.Error(w, "no", 403) }
	srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), `"method":"tools/call"`, reject, done))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "alpha", nil)
	if res.Succeeded || !res.GotResponse {
		t.Fatalf("%+v", res)
	}
}

func TestDoNilArgsSendEmptyObject(t *testing.T) {
	srv := httptest.NewServer(sdkServer(nil, "alpha"))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "alpha", nil)
	if !res.Succeeded {
		t.Fatalf("%+v", res)
	}
	for _, ex := range res.HTTP {
		if strings.Contains(ex.RequestBody, `"tools/call"`) {
			if !strings.Contains(ex.RequestBody, `"arguments":{}`) {
				t.Fatalf("body = %s", ex.RequestBody)
			}
			return
		}
	}
	t.Fatal("no tools/call exchange")
}

func TestDoRecordsBodiesTheSDKDoesNotRead(t *testing.T) {
	cases := []struct {
		name   string
		status int
		ctype  string
	}{
		{"503", 503, "text/plain"},
		{"429", 429, "text/plain"},
		{"html block page", 200, "text/html"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				w.WriteHeader(tc.status)
				io.WriteString(w, "gateway says BODY-MARKER")
			}))
			defer srv.Close()
			res := Do(context.Background(), srv.URL, "", "tools/list", "", nil)
			for _, ex := range res.HTTP {
				if strings.Contains(ex.ResponseBody, "BODY-MARKER") {
					return
				}
			}
			t.Fatalf("body not recorded: %+v", res.HTTP)
		})
	}
}

func TestDoLargeResultIntactButRecordingCapped(t *testing.T) {
	big := strings.Repeat("x", 200<<10)
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "big", Version: "0"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "big", Description: "big"},
			func(ctx context.Context, req *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, textOut, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: big}}}, textOut{}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "big", nil)
	if !res.Succeeded || len(res.Text) < len(big) {
		t.Fatalf("succeeded=%v text len=%d err=%q", res.Succeeded, len(res.Text), res.Err)
	}
	max := 0
	for _, ex := range res.HTTP {
		if len(ex.ResponseBody) > max {
			max = len(ex.ResponseBody)
		}
	}
	if max != 64<<10 {
		t.Fatalf("largest recorded body = %d, want %d", max, 64<<10)
	}
}

func TestDoListToolsFollowsPages(t *testing.T) {
	srv := httptest.NewServer(sdkServer(&mcp.ServerOptions{PageSize: 1}, "alpha", "beta", "gamma"))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/list", "", nil)
	names := append([]string(nil), res.ToolNames...)
	sort.Strings(names)
	if !res.Succeeded || strings.Join(names, ",") != "alpha,beta,gamma" {
		t.Fatalf("%+v", res)
	}
}

func TestDoListToolsLaterPageFailureFailsStep(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	fail := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) { http.Error(w, "boom", 500) }
	srv := httptest.NewServer(intercept(sdkServer(&mcp.ServerOptions{PageSize: 1}, "alpha", "beta"), `"cursor"`, fail, done))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/list", "", nil)
	if res.Succeeded || res.Err == "" || len(res.ToolNames) != 0 {
		t.Fatalf("%+v", res)
	}
	if !res.GotResponse {
		t.Fatal("a 500 is an answer")
	}
}

func TestDoCompleteHTMLBlockPageIsAnAnswer(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	page := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>blocked</html>")
	}
	srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), `"method":"tools/call"`, page, done))
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "alpha", nil)
	if res.Succeeded || !res.GotResponse {
		t.Fatalf("%+v", res)
	}
}

// --- fix round 3 ---

// reqIDFromRequest returns the JSON-RPC id of the request body, as raw JSON.
func reqIDFromRequest(r *http.Request) string {
	body, _ := io.ReadAll(r.Body)
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	json.Unmarshal(body, &m)
	return string(m.ID)
}

// errorEventThenHold answers with a complete SSE event carrying a JSON-RPC
// error for the request, then keeps the stream open until the test ends.
func errorEventThenHold(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	id := reqIDFromRequest(r)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, `data: {"jsonrpc":"2.0","id":`+id+`,"error":{"code":-32001,"message":"denied by policy"}}`+"\n\n")
	w.(http.Flusher).Flush()
	hang(w, r, done)
}

// partialEventThenDrop cuts the connection inside the event.
func partialEventThenDrop(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, `data: {"jsonrpc":"2.0","id":`)
	w.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}

func TestDoJSONRPCErrorOverOpenStreamIsAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), tc.marker, errorEventThenHold, done))
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if res.Succeeded || !res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
			}
		})
	}
}

func TestDoCutInsideEventIsNotAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), tc.marker, partialEventThenDrop, done))
			defer srv.Close()
			defer close(done)
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if res.Succeeded || res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
			}
		})
	}
}

// legacyHandshakeServer makes the SDK client fall back to initialize +
// notifications/initialized by refusing server/discover, then misbehaves on
// the request containing marker.
func legacyHandshakeServer(marker string) *httptest.Server {
	stateful := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "legacy", Version: "0"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "alpha", Description: "alpha"},
			func(ctx context.Context, req *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, textOut, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, textOut{}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{})
	refuseDiscover := func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) { http.Error(w, "no", 400) }
	return httptest.NewServer(intercept(intercept(stateful, `server/discover`, refuseDiscover, nil), marker, drop, nil))
}

func TestDoGoneAfterInitializeIsNotAnAnswer(t *testing.T) {
	srv := legacyHandshakeServer(`notifications/initialized`)
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "alpha", nil)
	if res.Succeeded || res.GotResponse {
		t.Fatalf("GotResponse=%v Succeeded=%v err=%q http=%d", res.GotResponse, res.Succeeded, res.Err, len(res.HTTP))
	}
}

func TestDoGoneOnMeasuredRequestAfterLegacyHandshakeIsNotAnAnswer(t *testing.T) {
	srv := legacyHandshakeServer(`"method":"tools/call"`)
	defer srv.Close()
	res := Do(context.Background(), srv.URL, "", "tools/call", "alpha", nil)
	if res.Succeeded || res.GotResponse {
		t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
	}
}

// --- fix round 4 ---

// serverRequestGateway answers the measured request (body contains marker)
// with an event stream carrying a server-to-client ping, handles the client's
// reply POST with reply, and then calls after(w, id) on the measured stream:
// after decides what, if anything, the measured request gets.
func serverRequestGateway(marker string, reply func(w http.ResponseWriter), after func(w http.ResponseWriter, id string), done <-chan struct{}) *httptest.Server {
	replied := make(chan struct{}, 1)
	next := sdkServer(nil, "alpha")
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		switch {
		case bytes.Contains(body, []byte(`"id":"p1"`)) && !bytes.Contains(body, []byte(`"method"`)):
			reply(w) // the client's reply to the ping
			replied <- struct{}{}
		case bytes.Contains(body, []byte(marker)):
			id := reqIDFromRequest(r)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, `data: {"jsonrpc":"2.0","id":"p1","method":"ping"}`+"\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-replied:
			case <-done:
				return
			}
			after(w, id)
		default:
			next.ServeHTTP(w, r)
		}
	}))
}

func TestDoReplyToServerRequestThenDroppedIsNotAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			dropStream := func(w http.ResponseWriter, _ string) { panic(http.ErrAbortHandler) }
			srv := serverRequestGateway(tc.marker, accept, dropStream, done)
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if !sawReplyPOST(res.HTTP) {
				t.Fatalf("the client never replied to the ping: %+v", res.HTTP)
			}
			if res.Succeeded || res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q http=%+v", res.GotResponse, res.Succeeded, res.Err, res.HTTP)
			}
		})
	}
}

func TestDoReplyToServerRequestThenErrorIsAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			errorThenHold := func(w http.ResponseWriter, id string) {
				io.WriteString(w, `data: {"jsonrpc":"2.0","id":`+id+`,"error":{"code":-32001,"message":"denied by policy"}}`+"\n\n")
				w.(http.Flusher).Flush()
				<-done
			}
			srv := serverRequestGateway(tc.marker, accept, errorThenHold, done)
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if !sawReplyPOST(res.HTTP) {
				t.Fatalf("the client never replied to the ping: %+v", res.HTTP)
			}
			if res.Succeeded || !res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q http=%+v", res.GotResponse, res.Succeeded, res.Err, res.HTTP)
			}
		})
	}
}

// The mirror path: the measured request gets a JSON-RPC error, but the
// client's reply to the ping gets no HTTP response. The measured request was
// answered, so the dead reply POST must not decide the step.
func TestDoDroppedReplyToServerRequestDoesNotHideAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			dropReply := func(w http.ResponseWriter) { drop(w, nil, nil) }
			errorThenHold := func(w http.ResponseWriter, id string) {
				io.WriteString(w, `data: {"jsonrpc":"2.0","id":`+id+`,"error":{"code":-32001,"message":"denied by policy"}}`+"\n\n")
				w.(http.Flusher).Flush()
				<-done
			}
			srv := serverRequestGateway(tc.marker, dropReply, errorThenHold, done)
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if res.Succeeded || !res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q http=%+v", res.GotResponse, res.Succeeded, res.Err, res.HTTP)
			}
		})
	}
}

func accept(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) }

func sawReplyPOST(exs []Exchange) bool {
	for _, ex := range exs {
		if strings.Contains(ex.RequestBody, `"id":"p1"`) && ex.Status == http.StatusAccepted {
			return true
		}
	}
	return false
}

// --- fix round 4, A4 ---

func emptyStreamEndsCleanly(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
}

// closeDelimitedCutJSON answers with a close-delimited body (no
// Content-Length, no chunked encoding) that stops inside the JSON.
func closeDelimitedCutJSON(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"+`{"jsonrpc":"2.0","id":`)
	conn.Close()
}

func emptyJSONBody(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

func emptyUntypedBody(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

func jsonNonRPCBody(w http.ResponseWriter, r *http.Request, done <-chan struct{}) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"error":"forbidden"}`)
}

func TestDoTwoHundredWithoutReadableAnswerIsNotAnAnswer(t *testing.T) {
	cases := []struct {
		name string
		bad  func(http.ResponseWriter, *http.Request, <-chan struct{})
	}{
		{"T7 stream ends cleanly without events", emptyStreamEndsCleanly},
		{"T8 close-delimited json cut short", closeDelimitedCutJSON},
		{"T9 empty json body", emptyJSONBody},
		{"T9 empty untyped body", emptyUntypedBody},
	}
	for _, tc := range cases {
		for _, m := range []struct{ name, marker, method, tool string }{
			{"call", `"method":"tools/call"`, "tools/call", "alpha"},
			{"list", `"method":"tools/list"`, "tools/list", ""},
		} {
			t.Run(tc.name+"/"+m.name, func(t *testing.T) {
				done := make(chan struct{})
				srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), m.marker, tc.bad, done))
				defer srv.Close()
				defer close(done)
				start := time.Now()
				res := Do(context.Background(), srv.URL, "", m.method, m.tool, nil)
				if time.Since(start) > 5*time.Second {
					t.Fatalf("took %v", time.Since(start))
				}
				if res.Succeeded || res.GotResponse {
					t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
				}
			})
		}
	}
}

// T7, second case: only a ping (reply answered 202), then the stream ends cleanly.
func TestDoStreamWithOnlyServerRequestEndingCleanlyIsNotAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			endCleanly := func(w http.ResponseWriter, _ string) {}
			srv := serverRequestGateway(tc.marker, accept, endCleanly, done)
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if !sawReplyPOST(res.HTTP) {
				t.Fatalf("the client never replied to the ping: %+v", res.HTTP)
			}
			if res.Succeeded || res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
			}
		})
	}
}

// T10 (guard): a complete JSON body that is not a JSON-RPC response is an answer.
func TestDoCompleteNonRPCJSONIsAnAnswer(t *testing.T) {
	for _, tc := range []struct{ name, marker, method, tool string }{
		{"call", `"method":"tools/call"`, "tools/call", "alpha"},
		{"list", `"method":"tools/list"`, "tools/list", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			srv := httptest.NewServer(intercept(sdkServer(nil, "alpha"), tc.marker, jsonNonRPCBody, done))
			defer srv.Close()
			defer close(done)
			start := time.Now()
			res := Do(context.Background(), srv.URL, "", tc.method, tc.tool, nil)
			if time.Since(start) > 5*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			if res.Succeeded || !res.GotResponse {
				t.Fatalf("GotResponse=%v Succeeded=%v err=%q", res.GotResponse, res.Succeeded, res.Err)
			}
		})
	}
}

// A raw step against a stateful server must carry the session the server
// issued, or the server refuses it, and speaks protocol 2025-11-25. Each
// DoCall opens its own session.
func TestRawStepWorksWithStatefulServer(t *testing.T) {
	srv := statefulEcho(t, nil)
	defer srv.Close()

	var ids []string
	for _, v := range []string{"v1", "v2"} {
		body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"k":"` + v + `"}}}`
		res := DoCall(context.Background(), srv.URL, "", Call{Method: "raw", Body: body})
		if !res.Succeeded || !res.GotResponse || !strings.Contains(res.Text, v) {
			t.Fatalf("%+v", res)
		}
		var rawEx *Exchange
		for i, ex := range res.HTTP {
			if ex.RequestBody == body {
				rawEx = &res.HTTP[i]
			}
		}
		if rawEx == nil {
			t.Fatalf("raw body not recorded: %+v", res.HTTP)
		}
		sid := rawEx.RequestHead["Mcp-Session-Id"]
		if len(sid) != 1 || sid[0] == "" || sid[0] == rawProtocolVersion {
			t.Fatalf("raw POST session id %v", sid)
		}
		if pv := rawEx.RequestHead["Mcp-Protocol-Version"]; len(pv) != 1 || pv[0] != rawProtocolVersion {
			t.Fatalf("raw POST protocol version %v, want %s", pv, rawProtocolVersion)
		}
		ids = append(ids, sid[0])
	}
	if ids[0] == ids[1] {
		t.Fatalf("both raw calls used session %s; each DoCall opens its own", ids[0])
	}
}

// seenRequest is one request a statefulEcho server received.
type seenRequest struct{ Method, Session, Version, Auth, Body string }

// statefulEcho is a stateful MCP server with one tool, echo; it appends every
// request it receives to *seen when seen is not nil.
func statefulEcho(t *testing.T, seen *[]seenRequest) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "stateful", Version: "0"}, nil)
		s.AddTool(&mcp.Tool{Name: "echo", InputSchema: json.RawMessage(`{"type":"object"}`)},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(req.Params.Arguments)}}}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			mu.Lock()
			*seen = append(*seen, seenRequest{r.Method, r.Header.Get("Mcp-Session-Id"), r.Header.Get("Mcp-Protocol-Version"), r.Header.Get("Authorization"), string(body)})
			mu.Unlock()
		}
		handler.ServeHTTP(w, r)
	}))
}

// A later step sends one raw POST on the session an earlier step opened: that
// session's ID, protocol version 2025-11-25, no initialize, and its own token
// (none when it has none).
func TestSessionReuse(t *testing.T) {
	var seen []seenRequest
	srv := statefulEcho(t, &seen)
	defer srv.Close()
	ctx := context.Background()

	first, sess := DoCallOpen(ctx, srv.URL, "tok-one", Call{Method: "tools/call", Name: "echo", Arguments: map[string]any{"k": "first"}})
	if sess == nil || sess.ID() == "" {
		t.Fatalf("no session: %+v", first)
	}
	defer sess.Close()
	if !first.Succeeded || !strings.Contains(first.Text, "first") {
		t.Fatalf("%+v", first)
	}
	n := len(seen)
	for _, tc := range []struct{ bearer, wantAuth string }{{"", ""}, {"tok-two", "Bearer tok-two"}} {
		res := DoCallOn(ctx, srv.URL, tc.bearer, sess, Call{Method: "tools/call", Name: "echo", Arguments: map[string]any{"k": "second"}})
		if !res.Succeeded || !res.GotResponse || !strings.Contains(res.Text, "second") {
			t.Fatalf("%+v", res)
		}
		if len(res.HTTP) != 1 || res.HTTP[0].Method != "POST" {
			t.Fatalf("want one POST, got %+v", res.HTTP)
		}
		got := seen[n]
		n++
		if got.Session != sess.ID() || got.Version != rawProtocolVersion || got.Auth != tc.wantAuth || strings.Contains(got.Body, "initialize") {
			t.Fatalf("request %+v: want session %s, version %s, auth %q, no initialize", got, sess.ID(), rawProtocolVersion, tc.wantAuth)
		}
	}
	if len(seen) != n {
		t.Fatalf("%d requests after the open step, want 2", len(seen)-(n-2))
	}
	// The first step's own requests used protocol 2025-11-25 too.
	for _, r := range seen {
		if r.Method == "POST" && r.Session != "" && r.Version != rawProtocolVersion {
			t.Errorf("request %+v: protocol version %q", r, r.Version)
		}
	}
	sess.Close()
	sess.Close() // safe twice
	last := seen[len(seen)-1]
	if last.Method != "DELETE" || last.Session != sess.ID() {
		t.Errorf("Close sent %+v, want the session DELETE", last)
	}
}

// A stateless server issues no session ID.
func TestSessionIDEmptyOnStatelessServer(t *testing.T) {
	srv := httptest.NewServer(sdkServer(nil, "alpha"))
	defer srv.Close()
	res, sess := DoCallOpen(context.Background(), srv.URL, "", Call{Method: "tools/call", Name: "alpha"})
	if sess == nil || sess.ID() != "" || !res.Succeeded {
		t.Fatalf("session %v id %q: %+v", sess, sess.ID(), res)
	}
	sess.Close()
}

// A resource returned as a base64 blob is data the step received: its decoded
// bytes must reach Text, or response_has_canary misses a leak sent as a blob.
func TestResourceReadDecodesBlob(t *testing.T) {
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		s := mcp.NewServer(&mcp.Implementation{Name: "fx", Version: "0"}, nil)
		s.AddResource(&mcp.Resource{URI: "records://tenant-b/b-1", Name: "b-1", MIMEType: "application/octet-stream"},
			func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
					{URI: req.Params.URI, MIMEType: "text/plain", Text: "plain part;"},
					{URI: req.Params.URI, MIMEType: "application/octet-stream", Blob: []byte("blob-canary-xyz")},
				}}, nil
			})
		return s
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res := DoCall(context.Background(), srv.URL, "", Call{Method: "resources/read", URI: "records://tenant-b/b-1"})
	if !res.Succeeded || res.Text != "plain part;blob-canary-xyz" {
		t.Fatalf("Succeeded=%v Err=%q Text=%q", res.Succeeded, res.Err, res.Text)
	}
}
