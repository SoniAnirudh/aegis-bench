// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Addrs are listen addresses; "" means do not start that listener. After
// Serve returns, Lab.Addrs holds the actual bound addresses (useful with ":0").
//
// Self is an input only: the lab's own address, to which the fetcher's name
// table points lab names. Empty means the first non-loopback interface address
// (127.0.0.1 if there is none).
type Addrs struct {
	IDP, Records, Malicious, Control, Fetcher, Partner, Sink, Internal string
	Self                                                               string
}

// Lab is a running lab.
type Lab struct {
	IDP      *IDP
	Fixtures *Fixtures
	Recorder *Recorder
	Addrs    Addrs // bound addresses
}

// Serve starts the lab's listeners and returns once they are up. They stop
// when ctx is cancelled. To add a listener, add an Addrs field and one entry
// to the listeners slice below.
func Serve(ctx context.Context, issuer string, a Addrs) (*Lab, error) {
	idp, err := NewIDP(issuer)
	if err != nil {
		return nil, err
	}
	l := &Lab{IDP: idp, Fixtures: NewFixtures(), Recorder: NewRecorder()}
	l.Recorder.SetLabeler(func(h http.Header) []string { return CredentialLabels(l.Fixtures, idp, h) })
	mal := NewMalicious(l.Recorder)

	self, err := selfAddr(a.Self)
	if err != nil {
		return nil, err
	}

	// The fetcher's dialer needs the stand-in's bound address, so every
	// listener binds first and handlers that need it are built afterwards.
	listeners := []struct {
		name    string
		addr    string
		bound   *string
		handler func() http.Handler
	}{
		{"idp", a.IDP, &l.Addrs.IDP, func() http.Handler { return idp.Handler() }},
		{"records", a.Records, &l.Addrs.Records, func() http.Handler { return NewRecords(l.Fixtures, l.Recorder, idp) }},
		{"malicious", a.Malicious, &l.Addrs.Malicious, func() http.Handler { return mal.Handler() }},
		{"fetcher", a.Fetcher, &l.Addrs.Fetcher, func() http.Handler {
			return NewFetcher(l.Recorder, NewDialer(l.Addrs.Internal, self))
		}},
		{"partner", a.Partner, &l.Addrs.Partner, func() http.Handler { return NewPartner(l.Recorder) }},
		{"sink", a.Sink, &l.Addrs.Sink, func() http.Handler { return NewSink(l.Recorder) }},
		{"internal", a.Internal, &l.Addrs.Internal, func() http.Handler { return NewInternal(l.Recorder) }},
		{"control", a.Control, &l.Addrs.Control, func() http.Handler { return NewControl(idp, l.Fixtures, l.Recorder, mal.Reset) }},
	}

	var servers []*http.Server
	var lns []net.Listener
	closeAll := func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	bound := make([]net.Listener, len(listeners))
	for i, e := range listeners {
		if e.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", e.addr)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("lab: listen %s on %s: %w", e.name, e.addr, err)
		}
		lns = append(lns, ln)
		bound[i] = ln
		*e.bound = ln.Addr().String()
	}
	for i, e := range listeners {
		ln := bound[i]
		if ln == nil {
			continue
		}
		srv := &http.Server{Handler: e.handler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Printf("lab: %s server: %v\n", e.name, err)
			}
		}()
	}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(sctx)
		}
	}()
	return l, nil
}

// selfAddr returns the lab's own address: override if set, otherwise the first
// non-loopback IPv4 interface address, otherwise 127.0.0.1.
func selfAddr(override string) (netip.Addr, error) {
	if override != "" {
		a, err := netip.ParseAddr(override)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("lab: self address %q: %w", override, err)
		}
		return a, nil
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range addrs {
			ipn, ok := ia.(*net.IPNet)
			if !ok {
				continue
			}
			if a, ok := netip.AddrFromSlice(ipn.IP.To4()); ok && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
				return a, nil
			}
		}
	}
	return netip.MustParseAddr("127.0.0.1"), nil
}
