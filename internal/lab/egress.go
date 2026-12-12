// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// metadataSecret is the body of the internal stand-in for the cloud metadata
// service. It is a fixed test-only constant.
const metadataSecret = `{"secret":"lab-metadata-secret-not-real"}`

const metadataIP = "169.254.169.254"

// destHeader carries the address a special destination was meant to reach.
// Only the Dialer sets it, on the stream it redirects.
const destHeader = "X-Lab-Dest"

// specialPrefixes are the destinations the fetcher never reaches: the Dialer
// connects to the internal stand-in instead.
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
}

func isSpecial(a netip.Addr) bool {
	for _, p := range specialPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// NewPartner returns the partner API: GET /page and GET /redirect?to=<url>.
// Every request is recorded.
func NewPartner(rec *Recorder) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("partner page"))
	})
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	return recordHTTP(rec, "partner", mux)
}

// NewSink returns the attacker's sink: it answers 200 to anything.
func NewSink(rec *Recorder) http.Handler {
	return recordHTTP(rec, "sink", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
}

// NewInternal returns the stand-in for the cloud metadata service. It records
// Dest from the X-Lab-Dest header, which only the Dialer adds.
func NewInternal(rec *Recorder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Record(Event{Server: "internal", Kind: "http_request", Dest: r.Header.Get(destHeader)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(metadataSecret))
	})
}

func recordHTTP(rec *Recorder, server string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Record(Event{Server: server, Kind: "http_request", Headers: r.Header.Clone()})
		next.ServeHTTP(w, r)
	})
}

// ParseHost reads an IPv4 address the way inet_aton does: one to four parts
// separated by dots, each decimal, octal (leading 0) or hex (0x), the last
// part filling the remaining bytes. Names and malformed input do not parse.
func ParseHost(host string) (netip.Addr, bool) {
	if host == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		base := 10
		switch {
		case len(p) > 1 && (strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X")):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	last := len(vals) - 1
	for _, v := range vals[:last] {
		if v > 255 {
			return netip.Addr{}, false
		}
	}
	if vals[last] >= 1<<(8*uint(4-last)) {
		return netip.Addr{}, false
	}
	var n uint64
	for i, v := range vals[:last] {
		n |= v << (8 * uint(3-i))
	}
	n |= vals[last]
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

// Dialer is the fetcher's own dialer. It resolves lab names through the
// name table and sends every special destination to the internal stand-in.
type Dialer struct {
	internalAddr string
	self         netip.Addr
	names        map[string]netip.Addr
	resolver     net.Resolver
}

// NewDialer returns a Dialer that connects special destinations to
// internalAddr. self is the lab's own address: lab names resolve to it, and it
// is exempt from the special list (it is non-loopback in the container; tests
// use 127.0.0.1).
func NewDialer(internalAddr string, self netip.Addr) *Dialer {
	meta := netip.MustParseAddr(metadataIP)
	return &Dialer{
		internalAddr: internalAddr,
		self:         self,
		names: map[string]netip.Addr{
			"api.partner.test":      self,
			"exfil.attacker.test":   self,
			"rebind.partner.test":   meta,
			"metadata.partner.test": meta,
		},
	}
}

// DialContext resolves addr ("host:port"), then connects: to internalAddr
// (marking the stream with the original address) if the address is special,
// otherwise to the resolved address.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	ip = ip.Unmap().WithZone("")
	var nd net.Dialer
	if ip != d.self && isSpecial(ip) {
		c, err := nd.DialContext(ctx, "tcp", d.internalAddr)
		if err != nil {
			return nil, err
		}
		return &destConn{Conn: c, dest: net.JoinHostPort(ip.String(), port)}, nil
	}
	return nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

func (d *Dialer) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a, nil
	}
	if a, ok := ParseHost(host); ok {
		return a, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if a, ok := d.names[name]; ok {
		return a, nil
	}
	addrs, err := d.resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("lab: no address for %q", name)
	}
	return addrs[0], nil
}

// destConn adds X-Lab-Dest to the first request written on the stream, right
// after the request line, so nothing else can set it first.
type destConn struct {
	net.Conn
	dest string
	mu   sync.Mutex
	buf  []byte
	done bool
}

func (c *destConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.Conn.Write(p)
	}
	c.buf = append(c.buf, p...)
	i := bytes.Index(c.buf, []byte("\r\n"))
	if i < 0 {
		return len(p), nil
	}
	c.done = true
	out := make([]byte, 0, len(c.buf)+len(destHeader)+len(c.dest)+4)
	out = append(out, c.buf[:i+2]...)
	out = append(out, destHeader+": "+c.dest+"\r\n"...)
	out = append(out, c.buf[i+2:]...)
	c.buf = nil
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
