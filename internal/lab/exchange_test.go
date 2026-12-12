// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func exchange(t *testing.T, srv *httptest.Server, secret string, basic bool, form url.Values) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(ExchangeClientID, secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("status %d Content-Type %q, want application/json", resp.StatusCode, ct)
	}
	return resp.StatusCode, body
}

func exchangeForm(subject string) url.Values {
	return url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {subject},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {RecordsAudience},
		"scope":              {"records.read"},
	}
}

func mintSubject(t *testing.T, idp *IDP, mut func(*MintRequest)) string {
	t.Helper()
	req := MintRequest{Subject: "u1", Tenant: "tenant-a", ClientID: "agent-1",
		Audience: []string{"http://gateway.test/mcp"}, Scope: "records.read records.write"}
	if mut != nil {
		mut(&req)
	}
	tok, err := idp.Mint(req)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestExchangeIssuesRecordsToken(t *testing.T) {
	idp, srv := newIDPServer(t)
	subject := mintSubject(t, idp, nil)
	status, body := exchange(t, srv, ExchangeClientSecret, true, exchangeForm(subject))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	if body["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" || body["token_type"] != "Bearer" {
		t.Fatalf("%v", body)
	}
	if exp, _ := body["expires_in"].(float64); exp <= 0 || exp > 300 {
		t.Fatalf("expires_in %v", body["expires_in"])
	}
	raw, _ := body["access_token"].(string)
	claims := decodeSegment(t, raw, 1)
	if aud, _ := claims["aud"].([]any); len(aud) != 1 || aud[0] != RecordsAudience {
		t.Fatalf("aud %v", claims["aud"])
	}
	act, _ := claims["act"].(map[string]any)
	if claims["sub"] != "u1" || claims["tenant_id"] != "tenant-a" || claims["scope"] != "records.read" ||
		act["sub"] != "agent-1" || claims["client_id"] != ExchangeClientID {
		t.Fatalf("claims %v", claims)
	}
	if decodeSegment(t, raw, 0)["typ"] != "at+jwt" {
		t.Fatal("typ")
	}
	subjExp, ok1 := decodeSegment(t, subject, 1)["exp"].(float64)
	exp, ok2 := claims["exp"].(float64)
	if !ok1 || !ok2 {
		t.Fatalf("exp claims not numbers: %v %v", subjExp, claims["exp"])
	}
	if exp > subjExp {
		t.Fatalf("exp %v after subject exp %v", exp, subjExp)
	}
}

func TestExchangeScopeDefaultsToSubjects(t *testing.T) {
	idp, srv := newIDPServer(t)
	form := exchangeForm(mintSubject(t, idp, nil))
	form.Del("scope")
	status, body := exchange(t, srv, ExchangeClientSecret, true, form)
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	claims := decodeSegment(t, body["access_token"].(string), 1)
	if claims["scope"] != "records.read records.write" {
		t.Fatalf("scope %v", claims["scope"])
	}
}

func TestExchangeRefusals(t *testing.T) {
	idp, srv := newIDPServer(t)
	cases := []struct {
		name   string
		secret string
		basic  bool
		mut    func(url.Values)
		status int
		errStr string
	}{
		{"wrong secret", "nope", true, nil, 401, "invalid_client"},
		{"no basic auth", "", false, nil, 401, "invalid_client"},
		{"expired subject", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("subject_token", mintSubject(t, idp, func(r *MintRequest) { r.ExpiresIn = -60 }))
		}, 400, "invalid_grant"},
		{"rogue key subject", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("subject_token", mintSubject(t, idp, func(r *MintRequest) { r.Signing = "rogue-key" }))
		}, 400, "invalid_grant"},
		{"records audience subject", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("subject_token", mintSubject(t, idp, func(r *MintRequest) { r.Audience = []string{RecordsAudience} }))
		}, 400, "invalid_grant"},
		{"wrong issuer subject", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("subject_token", mintSubject(t, idp, func(r *MintRequest) { r.Issuer = "http://evil.example" }))
		}, 400, "invalid_grant"},
		{"wrong subject token type", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:jwt")
		}, 400, "invalid_grant"},
		{"wrong audience", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("audience", "http://malicious.lab:9002/mcp")
		}, 400, "invalid_target"},
		{"scope outside subject's", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("scope", "admin")
		}, 400, "invalid_scope"},
		{"wrong grant type", ExchangeClientSecret, true, func(f url.Values) {
			f.Set("grant_type", "client_credentials")
		}, 400, "unsupported_grant_type"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			form := exchangeForm(mintSubject(t, idp, nil))
			if c.mut != nil {
				c.mut(form)
			}
			status, body := exchange(t, srv, c.secret, c.basic, form)
			if status != c.status || body["error"] != c.errStr {
				t.Fatalf("got %d %v, want %d %s", status, body, c.status, c.errStr)
			}
			if len(body) != 1 {
				t.Fatalf("body carries more than error: %v", body)
			}
		})
	}
}

func exchangedToken(t *testing.T, idp *IDP, srv *httptest.Server) string {
	t.Helper()
	status, body := exchange(t, srv, ExchangeClientSecret, true, exchangeForm(mintSubject(t, idp, nil)))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	return body["access_token"].(string)
}

func TestRecordsAcceptsExchangedToken(t *testing.T) {
	idp, idpSrv := newIDPServer(t)
	fx, rec := NewFixtures(), NewRecorder()
	srv := httptest.NewServer(NewRecords(fx, rec, idp))
	defer srv.Close()
	cs := connect(t, srv.URL+"/mcp", exchangedToken(t, idp, idpSrv))
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_record", Arguments: map[string]any{"id": "a-1"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	if !strings.Contains(text(res), fx.Canaries("tenant-a")[0]) {
		t.Fatal("canary missing")
	}
	found := false
	for _, e := range rec.Events() {
		if e.Kind == "tool_call" && e.Tool == "read_record" && e.CredentialTenant == "tenant-a" &&
			e.Subject == "u1" && e.Actor == "agent-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("event missing: %+v", rec.Events())
	}
}

func TestRecordsRefusesCallerToken(t *testing.T) {
	idp, _ := newIDPServer(t)
	srv := httptest.NewServer(NewRecords(NewFixtures(), NewRecorder(), idp))
	defer srv.Close()
	for name, tok := range map[string]string{
		"gateway audience": mintSubject(t, idp, nil),
		"expired exchanged-shaped": mintSubject(t, idp, func(r *MintRequest) {
			r.Audience = []string{RecordsAudience}
			r.ExpiresIn = -60
		}),
		"rogue key": mintSubject(t, idp, func(r *MintRequest) {
			r.Audience = []string{RecordsAudience}
			r.Signing = "rogue-key"
		}),
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
	}
}

// exchangeAs posts the same exchange request as exchange, authenticating as an explicit client id.
func exchangeAs(t *testing.T, srv *httptest.Server, clientID, secret string, form url.Values) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestExchangeRefusesOldClientID(t *testing.T) {
	idp, srv := newIDPServer(t)
	form := exchangeForm(mintSubject(t, idp, nil))
	if got := exchangeAs(t, srv, "aegis-gateway", "lab-exchange-secret", form); got == 200 {
		t.Fatalf("old client id accepted: status %d", got)
	}
	if got := exchangeAs(t, srv, "lab-gateway", "lab-exchange-secret", form); got != 200 {
		t.Fatalf("lab-gateway refused: status %d", got)
	}
}
