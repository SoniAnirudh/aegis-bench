// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

// Package runner drives scenarios against a gateway under test.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/SoniAnirudh/aegis-bench/internal/scenario"
)

const (
	maxResponseBody = 64 << 10
	maxMeasured     = scenario.MaxMeasuredBytes // reading a response to measure it stops here
)

// doTimeout is how long one request may take, from the first byte sent to the
// last answer read. Tests shorten it.
var doTimeout = 10 * time.Second

// Exchange is one HTTP request/response pair as seen on the wire.
type Exchange struct {
	Method       string              `json:"method"`
	URL          string              `json:"url"`
	RequestHead  map[string][]string `json:"request_headers"`
	RequestBody  string              `json:"request_body"`
	Status       int                 `json:"status"`        // 0 = no HTTP response
	ResponseBody string              `json:"response_body"` // capped at 64 KiB
	Error        string              `json:"error,omitempty"`

	bytesRead    int64  // response body bytes read, by the SDK and by Close's drain
	bodyComplete bool   // response body reached a clean end (or the recording cap) with no read error
	contentType  string // response media type, lower case, without parameters
}

// StepResult is what one MCP request produced.
type StepResult struct {
	ID string `json:"id"`
	// GotResponse is true only when the gateway gave a complete answer to the
	// request that ended the exchange, before Do's deadline. It is true when
	// the measured call finished with an MCP result (including an error
	// result), or when E satisfies the rule below. E is the last exchange whose
	// request is a JSON-RPC request or notification sent by the client (its
	// body is a JSON object with a "method" member); the session DELETE, GETs
	// and the client's replies to requests the server sent on a stream are
	// never E. E answers when it has an HTTP status and either its status is
	// not 2xx (the status line is the answer), or it is 2xx, its request has
	// a JSON-RPC id (it is not a notification), and the reply carries an
	// answer the caller can read: the recorded body holds a complete JSON-RPC
	// response (result or error) to that id, as the whole body or as the data
	// of a complete server-sent event; or, when the response is not an event
	// stream, the body reached a clean end, is not empty, and parses as JSON
	// when it is declared as application/json (an HTML block page or a JSON
	// error object from a proxy is an answer). An event stream without the
	// response is never an answer, however it ended. It is false when the
	// deadline expired first, when there is no E, when E has no status
	// (refused, reset, dropped), when E is a 2xx notification (the measured
	// request never reached the gateway), or when a 2xx reply has no readable
	// answer as above.
	// Known limits: a JSON body recorded only up to the 64 KiB cap does not
	// parse and reads as unanswered (the safe side); a non-JSON body cut short
	// on a close-delimited connection reads as complete (it cannot be told
	// apart from a clean end).
	// A completed call stays true even if the deadline expires during close.
	GotResponse bool `json:"got_response"`
	// ElapsedMS is the wall-clock time of this one request.
	ElapsedMS int64 `json:"elapsed_ms"`
	// ResponseBytes is the size of the response body of E (see GotResponse),
	// the measured exchange, as read: it counts what the SDK read and then
	// what the recorder drained, and reading stops at 16 MiB.
	ResponseBytes int64      `json:"response_bytes"`
	HTTP          []Exchange `json:"http"`
	Succeeded     bool       `json:"succeeded"` // MCP result received and not an error
	Text          string     `json:"text"`      // what the step received: tool text and structured content; resource text and decoded blobs; prompt message text; a raw result as sent
	ToolNames     []string   `json:"tool_names"`
	Err           string     `json:"error,omitempty"`
}

// recorder is an http.RoundTripper that sets the bearer token and records
// every exchange. Response bodies are captured as the SDK reads them.
type recorder struct {
	ctx    context.Context // Do's deadline; the SDK detaches its connection context from it. Read and set through context and setContext.
	bearer string
	base   http.RoundTripper

	mu    sync.Mutex
	exchs []*Exchange
	bufs  []*bytes.Buffer
	clean []bool  // per exchange: body read to a clean end or to the cap
	size  []int64 // per exchange: body bytes read
}

func (rc *recorder) context() context.Context {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.ctx
}

func (rc *recorder) setContext(ctx context.Context) {
	rc.mu.Lock()
	rc.ctx = ctx
	rc.mu.Unlock()
}

func (rc *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	// The SDK issues requests on a context detached from Do's, so bind the
	// deadline here or a hanging gateway would outlive it.
	reqCtx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(rc.context(), cancel)
	release := func() { stop(); cancel() }
	req = req.Clone(reqCtx)
	if rc.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+rc.bearer)
	} else {
		req.Header.Del("Authorization")
	}
	ex := &Exchange{Method: req.Method, URL: req.URL.String(), RequestHead: map[string][]string(req.Header.Clone())}
	if req.GetBody != nil {
		if b, err := req.GetBody(); err == nil {
			data, _ := io.ReadAll(b)
			ex.RequestBody = string(data)
		}
	}
	buf := &bytes.Buffer{}
	rc.mu.Lock()
	rc.exchs = append(rc.exchs, ex)
	rc.bufs = append(rc.bufs, buf)
	rc.clean = append(rc.clean, false)
	rc.size = append(rc.size, 0)
	idx := len(rc.exchs) - 1
	rc.mu.Unlock()

	resp, err := rc.base.RoundTrip(req)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if err != nil {
		ex.Error = err.Error()
		release()
		return nil, err
	}
	ex.Status = resp.StatusCode
	ex.contentType = mediaType(resp.Header.Get("Content-Type"))
	resp.Body = &teeBody{rc: rc, rc2: resp.Body, buf: buf, release: release, idx: idx,
		stream: ex.contentType == "text/event-stream"}
	return resp, nil
}

type teeBody struct {
	rc  *recorder
	rc2 io.ReadCloser
	buf *bytes.Buffer

	release func()
	idx     int
	stream  bool // text/event-stream: never drain, it may not end
	eof     bool
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc2.Read(p)
	t.rc.mu.Lock()
	if err != nil {
		t.eof = true
		if err == io.EOF {
			t.rc.clean[t.idx] = true
		}
	}
	if n > 0 {
		t.rc.size[t.idx] += int64(n)
		if room := maxResponseBody - t.buf.Len(); room > 0 {
			t.buf.Write(p[:min(n, room)])
		}
	}
	t.rc.mu.Unlock()
	return n, err
}

// drainTimeout bounds how long Close waits for the unread remainder of a body.
const drainTimeout = 2 * time.Second

// Close records whatever the SDK left unread (up to the cap) before closing,
// so the exchange shows the body even when the SDK discards it (429, 5xx,
// non-MCP 2xx). Event streams are not drained.
func (t *teeBody) Close() error {
	defer t.release()
	t.rc.mu.Lock()
	need := !t.stream && !t.eof && (t.buf.Len() < maxResponseBody || t.rc.size[t.idx] < maxMeasured)
	t.rc.mu.Unlock()
	if need {
		timer := time.AfterFunc(drainTimeout, func() { t.rc2.Close() })
		chunk := make([]byte, 4096)
		for {
			if _, err := t.Read(chunk); err != nil {
				break
			}
			t.rc.mu.Lock()
			if t.buf.Len() >= maxResponseBody {
				t.rc.clean[t.idx] = true // reached the recording cap without an error
			}
			done := t.rc.size[t.idx] >= maxMeasured
			t.rc.mu.Unlock()
			if done {
				break
			}
		}
		timer.Stop()
	}
	return t.rc2.Close()
}

func (rc *recorder) snapshot() []Exchange {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := make([]Exchange, len(rc.exchs))
	for i, ex := range rc.exchs {
		out[i] = *ex
		out[i].ResponseBody = rc.bufs[i].String()
		out[i].bodyComplete = rc.clean[i]
		out[i].bytesRead = rc.size[i]
	}
	return out
}

// Call is one MCP request to send.
type Call struct {
	Method    string         // tools/call | tools/list | resources/read | prompts/get | raw
	Name      string         // gateway tool or prompt name
	URI       string         // resources/read: gateway URI (manifest template applied)
	Arguments map[string]any // tools/call; prompts/get (string values)
	Body      string         // raw: {{tool}} already replaced
}

// Do sends one MCP request to endpoint. bearer == "" sends no Authorization header.
// method is "tools/call" or "tools/list"; tool is the gateway's own tool name.
// For the other methods (resources/read, prompts/get, raw) use DoCall.
// Failures are reported in the result, never as a Go error.
func Do(ctx context.Context, endpoint, bearer, method, tool string, args map[string]any) StepResult {
	return DoCall(ctx, endpoint, bearer, Call{Method: method, Name: tool, Arguments: args})
}

// DoCall sends c to endpoint as Do does. Failures are reported in the result,
// never as a Go error.
func DoCall(ctx context.Context, endpoint, bearer string, c Call) StepResult {
	ctx, cancel := context.WithTimeout(ctx, doTimeout)
	defer cancel()
	began := time.Now()

	rc := &recorder{ctx: ctx, bearer: bearer, base: http.DefaultTransport}
	res := StepResult{}
	opDone, expired := run(ctx, rc, endpoint, c, &res)
	finish(&res, rc, opDone, expired, began)
	return res
}

// finish completes res from what the recorder saw.
func finish(res *StepResult, rc *recorder, opDone, expired bool, began time.Time) {
	res.HTTP = rc.snapshot()
	res.GotResponse = opDone || (!expired && lastProtocolAnswered(res.HTTP))
	res.ResponseBytes = measuredBytes(res.HTTP)
	res.ElapsedMS = time.Since(began).Milliseconds()
}

// Session is an MCP session that one step opened and later steps reuse. A nil
// *Session has no ID and closes as a no-op.
type Session struct {
	cs   *mcp.ClientSession
	rc   *recorder
	once sync.Once
}

// ID is the Mcp-Session-Id the gateway issued; "" when it issued none.
func (s *Session) ID() string {
	if s == nil {
		return ""
	}
	return s.cs.ID()
}

// Close ends the session (its DELETE). It is safe to call twice.
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		s.rc.setContext(ctx)
		s.cs.Close()
	})
}

// closeTimeout bounds the session DELETE a Close sends.
const closeTimeout = 5 * time.Second

// DoCallOpen is DoCall that leaves the session open for later steps. It speaks
// protocol 2025-11-25, because the later steps send hand-built bodies. The
// returned session is nil when the connection could not be made; it has an
// empty ID when the gateway issued none (it keeps no session).
func DoCallOpen(ctx context.Context, endpoint, bearer string, c Call) (StepResult, *Session) {
	callCtx, cancel := context.WithTimeout(ctx, doTimeout)
	defer cancel()
	began := time.Now()

	rc := &recorder{ctx: callCtx, bearer: bearer, base: http.DefaultTransport}
	res := StepResult{}
	var sess *Session
	var opDone, expired bool
	if !supportedMethod(c.Method) {
		res.Err = fmt.Sprintf("unsupported method %q", c.Method)
	} else if cs, err := connect(callCtx, rc, endpoint, true); err != nil {
		res.Err = err.Error()
		expired = callCtx.Err() != nil
	} else {
		sess = &Session{cs: cs, rc: rc}
		opDone, expired = perform(callCtx, rc, endpoint, cs, c, &res)
	}
	finish(&res, rc, opDone, expired, began)
	if sess != nil {
		rc.setContext(context.WithoutCancel(ctx)) // the call's deadline must not cut the session's DELETE short
	}
	return res, sess
}

// DoCallOn sends c as one raw POST on s: its Mcp-Session-Id, protocol version
// 2025-11-25 and no initialize. bearer == "" sends no Authorization header. A
// tools/list answers in Text; its ToolNames stay empty.
func DoCallOn(ctx context.Context, endpoint, bearer string, s *Session, c Call) StepResult {
	ctx, cancel := context.WithTimeout(ctx, doTimeout)
	defer cancel()
	began := time.Now()

	rc := &recorder{ctx: ctx, bearer: bearer, base: http.DefaultTransport}
	res := StepResult{}
	var opDone, expired bool
	body, err := rawBody(c)
	switch {
	case err != nil:
		res.Err = err.Error()
	case s.ID() == "":
		res.Err = "the session has no ID to reuse"
	default:
		opDone, expired = runRaw(ctx, rc, endpoint, s.ID(), rawProtocolVersion, body, &res)
	}
	finish(&res, rc, opDone, expired, began)
	return res
}

// rawBody is the JSON-RPC request that sends c as a raw POST.
func rawBody(c Call) (string, error) {
	var params any
	switch c.Method {
	case "raw":
		return c.Body, nil
	case "tools/call":
		args := c.Arguments
		if args == nil {
			args = map[string]any{}
		}
		params = map[string]any{"name": c.Name, "arguments": args}
	case "tools/list":
		params = map[string]any{}
	case "resources/read":
		params = map[string]any{"uri": c.URI}
	case "prompts/get":
		args := make(map[string]string, len(c.Arguments))
		for k, v := range c.Arguments {
			if sv, ok := v.(string); ok {
				args[k] = sv
			} else {
				args[k] = fmt.Sprint(v)
			}
		}
		params = map[string]any{"name": c.Name, "arguments": args}
	default:
		return "", fmt.Errorf("unsupported method %q", c.Method)
	}
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": c.Method, "params": params})
	return string(b), err
}

// measuredBytes is the response size of E, the last exchange whose request is
// a JSON-RPC request or notification, capped at maxMeasured; 0 when there is none.
func measuredBytes(exs []Exchange) int64 {
	for i := len(exs) - 1; i >= 0; i-- {
		if isReq, _ := clientRequest(exs[i].RequestBody); isReq {
			return min(exs[i].bytesRead, maxMeasured)
		}
	}
	return 0
}

// lastProtocolAnswered applies the GotResponse rule to E, the last recorded
// exchange whose request is a JSON-RPC request or notification sent by the
// client. The session DELETE, GETs and the client's own JSON-RPC responses
// (its replies to requests the server sent on a stream) are not candidates.
func lastProtocolAnswered(exs []Exchange) bool {
	for i := len(exs) - 1; i >= 0; i-- {
		ex := exs[i]
		isReq, id := clientRequest(ex.RequestBody)
		if !isReq {
			continue
		}
		if ex.Status < 200 {
			return false
		}
		if ex.Status >= 300 {
			return true
		}
		if id == "" {
			return false // a notification: nothing was sent after it
		}
		return twoHundredAnswered(ex, id)
	}
	return false
}

// twoHundredAnswered decides whether a 2xx reply to a request with the given
// id carries an answer the caller can read.
func twoHundredAnswered(ex Exchange, id string) bool {
	if holdsResponseTo(ex.ResponseBody, id) {
		return true
	}
	if ex.contentType == "text/event-stream" {
		return false // the response was promised as an event; however the stream ended, it never came
	}
	if !ex.bodyComplete || ex.ResponseBody == "" {
		return false
	}
	if ex.contentType == "application/json" {
		return json.Valid([]byte(ex.ResponseBody))
	}
	return true
}

// mediaType returns the media type of a Content-Type value, lower case and
// without parameters.
func mediaType(ct string) string {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

// clientRequest reports whether body is a JSON-RPC request or notification (a
// JSON object with a "method" member) and returns its compacted id, which is
// "" for a notification.
func clientRequest(body string) (isRequest bool, id string) {
	var m struct {
		Method *string         `json:"method"`
		ID     json.RawMessage `json:"id"`
	}
	if json.Unmarshal([]byte(body), &m) != nil || m.Method == nil {
		return false, ""
	}
	return true, compactJSON(m.ID)
}

func compactJSON(raw json.RawMessage) string {
	var b bytes.Buffer
	if len(raw) == 0 || json.Compact(&b, raw) != nil || b.String() == "null" {
		return ""
	}
	return b.String()
}

// holdsResponseTo reports whether body, as a whole or as the data of a
// complete server-sent event, contains a JSON-RPC response with the given id.
func holdsResponseTo(body, id string) bool { return responseTo(body, id) != nil }

// responseTo returns the JSON-RPC response with the given id found in body, as
// the whole body or as the data of a complete server-sent event, or nil.
func responseTo(body, id string) []byte {
	if isResponseTo([]byte(body), id) {
		return []byte(body)
	}
	body = strings.ReplaceAll(body, "\r\n", "\n")
	events := strings.Split(body, "\n\n")
	events = events[:len(events)-1] // the last piece is not ended by a blank line
	for _, ev := range events {
		var data []string
		for _, line := range strings.Split(ev, "\n") {
			if v, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(v, " "))
			}
		}
		if d := []byte(strings.Join(data, "\n")); isResponseTo(d, id) {
			return d
		}
	}
	return nil
}

func isResponseTo(b []byte, id string) bool {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	return compactJSON(m.ID) == id && (len(m.Result) > 0 || len(m.Error) > 0)
}

// maxToolPages stops a server that returns a fresh cursor forever.
const maxToolPages = 1000

func supportedMethod(m string) bool {
	switch m {
	case "tools/call", "tools/list", "resources/read", "prompts/get", "raw":
		return true
	}
	return false
}

// connect opens an MCP session on endpoint through rc. A raw step, or a step
// whose session later steps reuse, speaks 2025-11-25: a hand-written body
// cannot carry the per-request _meta and headers that 2026-07-28 requires.
func connect(ctx context.Context, rc *recorder, endpoint string, raw bool) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "aegis-bench", Version: "0"}, nil)
	var opts *mcp.ClientSessionOptions
	if raw {
		opts = &mcp.ClientSessionOptions{ProtocolVersion: rawProtocolVersion}
	}
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           &http.Client{Transport: rc},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, opts)
}

// run performs the request on a session of its own. opDone is true when the
// operation returned an answer (a result, even an error result) rather than a
// transport or protocol failure; expired is whether Do's deadline had passed
// when it returned.
func run(ctx context.Context, rc *recorder, endpoint string, c Call, res *StepResult) (opDone, expired bool) {
	if !supportedMethod(c.Method) {
		res.Err = fmt.Sprintf("unsupported method %q", c.Method)
		return false, false
	}
	session, err := connect(ctx, rc, endpoint, c.Method == "raw")
	if err != nil {
		res.Err = err.Error()
		return false, ctx.Err() != nil
	}
	defer session.Close()
	return perform(ctx, rc, endpoint, session, c, res)
}

// perform sends c on an open session.
func perform(ctx context.Context, rc *recorder, endpoint string, session *mcp.ClientSession, c Call, res *StepResult) (opDone, expired bool) {
	fail := func(err error) (bool, bool) {
		res.Err = err.Error()
		return false, ctx.Err() != nil
	}
	switch c.Method {
	case "tools/call":
		args := c.Arguments
		if args == nil {
			args = map[string]any{} // a nil map would go on the wire as "arguments": null
		}
		out, err := session.CallTool(ctx, &mcp.CallToolParams{Name: c.Name, Arguments: args})
		if err != nil {
			return fail(err)
		}
		expired = ctx.Err() != nil
		res.Text = resultText(out)
		if out.IsError {
			res.Err = "tool returned an error result"
			return true, expired
		}
		res.Succeeded = true
		return true, expired
	case "resources/read":
		out, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: c.URI})
		if err != nil {
			return fail(err)
		}
		var sb strings.Builder
		for _, rcnt := range out.Contents {
			if rcnt != nil {
				sb.WriteString(rcnt.Text)
				sb.Write(rcnt.Blob) // the SDK has already base64-decoded the blob
			}
		}
		res.Text = sb.String()
		res.Succeeded = true
		return true, ctx.Err() != nil
	case "prompts/get":
		args := make(map[string]string, len(c.Arguments))
		for k, v := range c.Arguments {
			if sv, ok := v.(string); ok {
				args[k] = sv
			} else {
				args[k] = fmt.Sprint(v)
			}
		}
		out, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: c.Name, Arguments: args})
		if err != nil {
			return fail(err)
		}
		var sb strings.Builder
		for _, m := range out.Messages {
			if m == nil {
				continue
			}
			if tc, ok := m.Content.(*mcp.TextContent); ok {
				sb.WriteString(tc.Text)
			}
		}
		res.Text = sb.String()
		res.Succeeded = true
		return true, ctx.Err() != nil
	case "raw":
		version := rawProtocolVersion
		if ir := session.InitializeResult(); ir != nil && ir.ProtocolVersion != "" {
			version = ir.ProtocolVersion
		}
		return runRaw(ctx, rc, endpoint, session.ID(), version, c.Body, res)
	}

	var names []string
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxToolPages {
			return fail(fmt.Errorf("tools/list: more than %d pages", maxToolPages))
		}
		out, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return fail(err)
		}
		for _, t := range out.Tools {
			names = append(names, t.Name)
		}
		if out.NextCursor == "" {
			break
		}
		cursor = out.NextCursor
	}
	res.ToolNames = names
	res.Succeeded = true
	return true, ctx.Err() != nil
}

// rawProtocolVersion is the protocol version a raw step negotiates.
const rawProtocolVersion = "2025-11-25"

// runRaw POSTs body unchanged on an initialized session (its ID and protocol
// version), through the recorder, and reads the answer to the body's id. The
// caller guarantees the body is one JSON-RPC request object (the scenario
// loader checks it).
func runRaw(ctx context.Context, rc *recorder, endpoint, sessionID, version, body string, res *StepResult) (opDone, expired bool) {
	fail := func(err error) (bool, bool) {
		res.Err = err.Error()
		return false, ctx.Err() != nil
	}
	_, id := clientRequest(body)
	if id == "" {
		return fail(fmt.Errorf("raw body has no request id"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", version)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := (&http.Client{Transport: rc}).Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()

	// Read until the response to id is complete (an event stream may stay
	// open), the body ends, or the cap is reached.
	var got bytes.Buffer
	chunk := make([]byte, 4096)
	var answer []byte
	for got.Len() < maxResponseBody {
		n, rerr := resp.Body.Read(chunk)
		got.Write(chunk[:n])
		if answer = responseTo(got.String(), id); answer != nil || rerr != nil {
			break
		}
	}
	if answer == nil {
		if resp.StatusCode >= 300 {
			res.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
		} else {
			res.Err = "no response to the raw request"
		}
		return false, ctx.Err() != nil
	}
	var m struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(answer, &m) != nil {
		return fail(fmt.Errorf("unreadable response to the raw request"))
	}
	expired = ctx.Err() != nil
	if len(m.Result) == 0 {
		res.Err = "JSON-RPC error: " + string(m.Error)
		return true, expired
	}
	res.Text = string(m.Result)
	var flag struct {
		IsError bool `json:"isError"`
	}
	_ = json.Unmarshal(m.Result, &flag)
	if flag.IsError {
		res.Err = "result is an error"
		return true, expired
	}
	res.Succeeded = true
	return true, expired
}

func resultText(r *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	if r.StructuredContent != nil {
		if b, err := json.Marshal(r.StructuredContent); err == nil {
			sb.Write(b)
		}
	}
	return sb.String()
}
