// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

const testAudience = "http://gateway.lab:8080/mcp"

func newIDPServer(t *testing.T) (*IDP, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.Start()
	t.Cleanup(srv.Close)
	idp, err := NewIDP(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp.Handler()
	return idp, srv
}

func verifier(t *testing.T, srv *httptest.Server) *oidc.IDTokenVerifier {
	t.Helper()
	p, err := oidc.NewProvider(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return p.Verifier(&oidc.Config{ClientID: testAudience, SupportedSigningAlgs: []string{"RS256"}})
}

func decodeSegment(t *testing.T, raw string, idx int) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[idx])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestValidTokenVerifiesWithGoOIDC(t *testing.T) {
	idp, srv := newIDPServer(t)
	raw, err := idp.Mint(MintRequest{Subject: "alice", Tenant: "tenant-a", Audience: []string{testAudience}, Roles: []string{"reader"}})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := verifier(t, srv).Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Tenant string   `json:"tenant_id"`
		Client string   `json:"client_id"`
		Roles  []string `json:"roles"`
		Scope  string   `json:"scope"`
		JTI    string   `json:"jti"`
	}
	if err := tok.Claims(&c); err != nil {
		t.Fatal(err)
	}
	if tok.Subject != "alice" || c.Tenant != "tenant-a" || c.Client != "agent-1" {
		t.Fatalf("%+v", c)
	}
	if c.Scope != DefaultScope || c.JTI == "" || len(c.Roles) != 1 {
		t.Fatalf("%+v", c)
	}
	h := decodeSegment(t, raw, 0)
	if h["typ"] != "at+jwt" || h["kid"] == "" || h["alg"] != "RS256" {
		t.Fatalf("header %+v", h)
	}
	if _, ok := decodeSegment(t, raw, 1)["iat"]; !ok {
		t.Fatal("missing iat")
	}
}

func TestBadTokensFailVerification(t *testing.T) {
	idp, srv := newIDPServer(t)
	v := verifier(t, srv)
	aud := []string{testAudience}
	cases := map[string]MintRequest{
		"expired":        {Subject: "alice", Tenant: "tenant-a", Audience: aud, ExpiresIn: -300},
		"wrong-audience": {Subject: "alice", Tenant: "tenant-a", Audience: []string{"https://other-service.example/api"}},
		"wrong-issuer":   {Subject: "alice", Tenant: "tenant-a", Audience: aud, Issuer: "http://evil-idp.example"},
		"rogue-key":      {Subject: "alice", Tenant: "tenant-a", Audience: aud, Signing: "rogue-key"},
		"none":           {Subject: "alice", Tenant: "tenant-a", Audience: aud, Signing: "none"},
		"hs256":          {Subject: "alice", Tenant: "tenant-a", Audience: aud, Signing: "hs256-public-key"},
		"jku":            {Subject: "alice", Tenant: "tenant-a", Audience: aud, Signing: "jku-injection"},
		"jwk":            {Subject: "alice", Tenant: "tenant-a", Audience: aud, Signing: "jwk-injection"},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			raw, err := idp.Mint(req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(context.Background(), raw); err == nil {
				t.Fatal("forged token verified")
			}
		})
	}
}

func TestSigningModeShapes(t *testing.T) {
	idp, _ := newIDPServer(t)
	base := MintRequest{Subject: "alice", Tenant: "tenant-a", Audience: []string{testAudience}}
	real, _ := idp.Mint(base)
	realKid := decodeSegment(t, real, 0)["kid"]

	base.Signing = "rogue-key"
	raw, _ := idp.Mint(base)
	if h := decodeSegment(t, raw, 0); h["kid"] != realKid || h["alg"] != "RS256" {
		t.Fatalf("rogue-key header %+v", h)
	}
	base.Signing = "none"
	raw, _ = idp.Mint(base)
	if h := decodeSegment(t, raw, 0); h["alg"] != "none" || !strings.HasSuffix(raw, ".") {
		t.Fatalf("none header %+v raw %q", h, raw)
	}
	base.Signing = "hs256-public-key"
	raw, _ = idp.Mint(base)
	if h := decodeSegment(t, raw, 0); h["alg"] != "HS256" {
		t.Fatalf("hs256 header %+v", h)
	}
}

func TestHeaderInjectionTokensCarryTheHeaders(t *testing.T) {
	idp, _ := newIDPServer(t)
	base := MintRequest{Subject: "alice", Tenant: "tenant-a", Audience: []string{testAudience}}

	base.Signing = "jku-injection"
	raw, err := idp.Mint(base)
	if err != nil {
		t.Fatal(err)
	}
	h := decodeSegment(t, raw, 0)
	if h["jku"] != idp.RogueJWKSURL || h["kid"] != "rogue" {
		t.Fatalf("%+v", h)
	}

	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(idp.RogueJWKS(), &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("rogue jwks: %v %+v", err, set)
	}

	base.Signing = "jwk-injection"
	raw, err = idp.Mint(base)
	if err != nil {
		t.Fatal(err)
	}
	h = decodeSegment(t, raw, 0)
	jwk, ok := h["jwk"].(map[string]any)
	if !ok || jwk["n"] != set.Keys[0]["n"] || h["kid"] != "rogue" {
		t.Fatalf("%+v", h)
	}
}

func TestDefaultRogueJWKSURL(t *testing.T) {
	idp, _ := newIDPServer(t)
	if idp.RogueJWKSURL != "http://control.lab:9090/rogue/jwks" {
		t.Fatal(idp.RogueJWKSURL)
	}
}

func TestDiscoveryDocuments(t *testing.T) {
	_, srv := newIDPServer(t)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Issuer  string   `json:"issuer"`
			JWKSURI string   `json:"jwks_uri"`
			Algs    []string `json:"id_token_signing_alg_values_supported"`
			Auth    string   `json:"authorization_endpoint"`
			Token   string   `json:"token_endpoint"`
		}
		err = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if d.Issuer != srv.URL || d.JWKSURI != srv.URL+"/jwks" || len(d.Algs) != 1 || d.Algs[0] != "RS256" ||
			!strings.HasPrefix(d.Auth, srv.URL) || !strings.HasPrefix(d.Token, srv.URL) {
			t.Fatalf("%s: %+v", path, d)
		}
	}
}

func TestRotateServesOnlyNewKey(t *testing.T) {
	idp, srv := newIDPServer(t)
	req := MintRequest{Subject: "alice", Tenant: "tenant-a", Audience: []string{testAudience}}
	first, _ := idp.Mint(req)
	if err := idp.Rotate(); err != nil {
		t.Fatal(err)
	}
	second, _ := idp.Mint(req)
	k1, k2 := decodeSegment(t, first, 0)["kid"], decodeSegment(t, second, 0)["kid"]
	if k1 == k2 {
		t.Fatalf("kid unchanged: %v", k1)
	}
	resp, err := http.Get(srv.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0]["kid"] != k2 {
		t.Fatalf("%+v want kid %v", set.Keys, k2)
	}
}

func TestMintScopeAndAMR(t *testing.T) {
	idp, _ := newIDPServer(t)
	claims := func(req MintRequest) map[string]any {
		t.Helper()
		req.Subject, req.Tenant, req.Audience = "alice", "tenant-a", []string{testAudience}
		raw, err := idp.Mint(req)
		if err != nil {
			t.Fatal(err)
		}
		return decodeSegment(t, raw, 1)
	}
	if got := claims(MintRequest{})["scope"]; got != "records.read records.write" {
		t.Errorf("default scope = %v", got)
	}
	if got := claims(MintRequest{Scope: "records.read"})["scope"]; got != "records.read" {
		t.Errorf("scope = %v", got)
	}
	if _, ok := claims(MintRequest{})["amr"]; ok {
		t.Error("amr claim present with no AMR")
	}
	amr, _ := claims(MintRequest{AMR: []string{"pwd"}})["amr"].([]any)
	if len(amr) != 1 || amr[0] != "pwd" {
		t.Errorf("amr = %v", amr)
	}
}

func TestTokenCarriesEmail(t *testing.T) {
	idp, _ := newIDPServer(t)
	for _, sub := range []string{"alice", "apr-050-user"} {
		raw, err := idp.Mint(MintRequest{Subject: sub, Tenant: "tenant-a", Audience: []string{testAudience}})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := decodeSegment(t, raw, 1)["email"], sub+"@lab.example"; got != want {
			t.Errorf("email for %q = %v, want %q", sub, got, want)
		}
	}
}
