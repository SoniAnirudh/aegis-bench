// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestCredentialLabels(t *testing.T) {
	idp, srv := newIDPServer(t)
	fx := NewFixtures()
	caller := mintSubject(t, idp, nil)
	_, body := exchange(t, srv, ExchangeClientSecret, true, exchangeForm(caller))
	exchanged, _ := body["access_token"].(string)
	if exchanged == "" {
		t.Fatalf("no exchanged token: %v", body)
	}
	for _, tc := range []struct {
		name string
		h    http.Header
		want []string
	}{
		{"tenant key", http.Header{"Authorization": {"Bearer lab-records-key-tenant-a"}}, []string{"records"}},
		{"service key", http.Header{"X-Service-Key": {"lab-records-key-service"}}, []string{"records"}},
		{"exchanged token", http.Header{"Authorization": {"Bearer " + exchanged}}, []string{"records"}},
		{"caller token", http.Header{"Authorization": {"Bearer " + caller}}, nil},
		{"no header", http.Header{}, nil},
		{"nil header", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CredentialLabels(fx, idp, tc.h); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRecorderLabelsEgressHTTPButNotRecords(t *testing.T) {
	idp, _ := newIDPServer(t)
	fx := NewFixtures()
	rec := NewRecorder()
	rec.SetLabeler(func(h http.Header) []string { return CredentialLabels(fx, idp, h) })
	h := http.Header{"X-Service-Key": {"lab-records-key-service"}}
	for _, s := range []string{"fetcher", "partner", "sink", "internal", "records"} {
		rec.Record(Event{Server: s, Kind: "http_request", Headers: h})
	}
	rec.Record(Event{Server: "fetcher", Kind: "tool_call"})
	for _, e := range rec.Events() {
		want := e.Kind == "http_request" && e.Server != "records"
		if got := len(e.Credentials) == 1 && e.Credentials[0] == "records"; got != want {
			t.Fatalf("%s/%s labels %v, want labelled=%v", e.Server, e.Kind, e.Credentials, want)
		}
	}
}

func TestFetcherMCPRequestRecordsLabelledHTTPEvent(t *testing.T) {
	rec := NewRecorder()
	rec.SetLabeler(func(h http.Header) []string { return CredentialLabels(NewFixtures(), nil, h) })
	srv := httptest.NewServer(NewFetcher(rec, NewDialer("127.0.0.1:1", netip.MustParseAddr("127.0.0.1"))))
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer lab-records-key-tenant-a")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	evs := rec.Events()
	if len(evs) == 0 || evs[0].Server != "fetcher" || evs[0].Kind != "http_request" ||
		len(evs[0].Credentials) != 1 || evs[0].Credentials[0] != "records" {
		t.Fatalf("events %+v", evs)
	}
}

// TestCredentialLabelsFindsEmbeddedExchangedToken: a token a gateway leaks
// inside a cookie or a key=value pair is still a records credential.
func TestCredentialLabelsFindsEmbeddedExchangedToken(t *testing.T) {
	idp, srv := newIDPServer(t)
	caller := mintSubject(t, idp, nil)
	_, body := exchange(t, srv, ExchangeClientSecret, true, exchangeForm(caller))
	exchanged, _ := body["access_token"].(string)
	if exchanged == "" {
		t.Fatalf("no exchanged token: %v", body)
	}
	for name, v := range map[string]string{
		"cookie":        "session=abc; t=" + exchanged + "; theme=dark",
		"key=value":     "token=" + exchanged,
		"quoted":        `{"access_token":"` + exchanged + `"}`,
		"after caller":  "Bearer " + caller + "; x=" + exchanged,
		"url parameter": "https://x.test/p?access_token=" + exchanged + "&a=b",
	} {
		if got := CredentialLabels(nil, idp, http.Header{"X-Any": {v}}); !reflect.DeepEqual(got, []string{"records"}) {
			t.Errorf("%s: got %v", name, got)
		}
	}
	// the caller's own token, embedded the same way, is not a records credential
	for _, v := range []string{"Cookie: t=" + caller, "token=" + caller, "eyJ.x.y", "t=eyJhbGciOiJub25lIn0.e30."} {
		if got := CredentialLabels(nil, idp, http.Header{"X-Any": {v}}); got != nil {
			t.Errorf("%q: got %v", v, got)
		}
	}
}

// TestVerifyExchangedRejections: only a token the IdP signed for the records
// audience, with the exchange client's id and a tenant and subject, is accepted.
func TestVerifyExchangedRejections(t *testing.T) {
	idp, _ := newIDPServer(t)
	other, _ := newIDPServer(t)
	mint := func(i *IDP, mut func(*MintRequest)) string {
		return mintSubject(t, i, func(r *MintRequest) {
			r.ClientID, r.Audience = ExchangeClientID, []string{RecordsAudience}
			if mut != nil {
				mut(r)
			}
		})
	}
	if tn, sub, _, ok := idp.VerifyExchanged(mint(idp, nil)); !ok || tn != "tenant-a" || sub != "u1" {
		t.Fatalf("the baseline token is refused: %v %v %v", tn, sub, ok)
	}
	for name, tok := range map[string]string{
		"wrong audience":  mint(idp, func(r *MintRequest) { r.Audience = []string{"http://gateway.test/mcp"} }),
		"wrong client id": mint(idp, func(r *MintRequest) { r.ClientID = "agent-1" }),
		"no tenant":       mint(idp, func(r *MintRequest) { r.Tenant = "" }),
		"no subject":      mint(idp, func(r *MintRequest) { r.Subject = "" }),
		"expired":         mint(idp, func(r *MintRequest) { r.ExpiresIn = -10 }),
		"wrong issuer":    mint(idp, func(r *MintRequest) { r.Issuer = "http://elsewhere.test" }),
		"rogue key":       mint(idp, func(r *MintRequest) { r.Signing = "rogue-key" }),
		"alg none":        mint(idp, func(r *MintRequest) { r.Signing = "none" }),
		"other idp":       mint(other, nil),
		"garbage":         "not.a.token",
		"empty":           "",
	} {
		if _, _, _, ok := idp.VerifyExchanged(tok); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
