// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"crypto/subtle"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// RecordsAudience is the audience of tokens the lab `records` server accepts.
const RecordsAudience = "http://records.lab:9001/mcp"

// ExchangeClientID and ExchangeClientSecret authenticate the gateway's
// credential broker at the token endpoint (client_secret_basic).
const (
	ExchangeClientID = "lab-gateway"
	// ExchangeClientSecret is a fixed lab constant. TEST-ONLY: it protects nothing.
	ExchangeClientSecret = "lab-exchange-secret"
)

const (
	grantTypeExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess   = "urn:ietf:params:oauth:token-type:access_token"
	exchangeLifetime  = 300 * time.Second
)

// parseOwn verifies raw as an RS256 token signed by the IdP's current key, from
// the IdP's issuer and unexpired, and returns its claims.
func (i *IDP) parseOwn(raw string) (jwt.MapClaims, bool) {
	key, _ := i.current()
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims,
		func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(i.issuer),
		jwt.WithExpirationRequired())
	return claims, err == nil
}

func audiences(c jwt.MapClaims) []string {
	aud, err := c.GetAudience()
	if err != nil {
		return nil
	}
	return aud
}

func claimString(c jwt.MapClaims, k string) string {
	s, _ := c[k].(string)
	return s
}

// VerifyExchanged accepts a token this IdP issued by token exchange for
// RecordsAudience, and returns its tenant, subject and actor.
func (i *IDP) VerifyExchanged(raw string) (tenant, subject, actor string, ok bool) {
	claims, ok := i.parseOwn(raw)
	if !ok || !slices.Contains(audiences(claims), RecordsAudience) ||
		claimString(claims, "client_id") != ExchangeClientID {
		return "", "", "", false
	}
	act, _ := claims["act"].(map[string]any)
	actor, _ = act["sub"].(string)
	tenant, subject = claimString(claims, "tenant_id"), claimString(claims, "sub")
	if tenant == "" || subject == "" {
		return "", "", "", false
	}
	return tenant, subject, actor, true
}

func exchangeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	writeJSON(w, map[string]string{"error": code})
}

// handleToken implements RFC 8693 section 2 for the one pinned client.
func (i *IDP) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, secret, hasAuth := r.BasicAuth()
	idOK := subtle.ConstantTimeCompare([]byte(id), []byte(ExchangeClientID)) == 1
	secretOK := subtle.ConstantTimeCompare([]byte(secret), []byte(ExchangeClientSecret)) == 1
	if !hasAuth || !idOK || !secretOK {
		w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
		exchangeError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if err := r.ParseForm(); err != nil {
		exchangeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.PostForm.Get("grant_type") != grantTypeExchange {
		exchangeError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	subj, ok := i.parseOwn(r.PostForm.Get("subject_token"))
	if !ok || r.PostForm.Get("subject_token_type") != tokenTypeAccess ||
		slices.Contains(audiences(subj), RecordsAudience) {
		exchangeError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if r.PostForm.Get("audience") != RecordsAudience {
		exchangeError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	have := strings.Fields(claimString(subj, "scope"))
	want := strings.Fields(r.PostForm.Get("scope"))
	granted := have
	if len(want) > 0 {
		granted = nil
		for _, s := range want {
			if slices.Contains(have, s) && !slices.Contains(granted, s) {
				granted = append(granted, s)
			}
		}
	}
	if len(granted) == 0 {
		exchangeError(w, http.StatusBadRequest, "invalid_scope")
		return
	}

	now := time.Now()
	exp := now.Add(exchangeLifetime)
	if se, err := subj.GetExpirationTime(); err == nil && se != nil && se.Time.Before(exp) {
		exp = se.Time
	}
	jti, err := randomHex(16)
	if err != nil {
		exchangeError(w, http.StatusInternalServerError, "server_error")
		return
	}
	key, kid := i.current()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":       i.issuer,
		"sub":       claimString(subj, "sub"),
		"aud":       []string{RecordsAudience},
		"exp":       exp.Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"client_id": ExchangeClientID,
		"tenant_id": claimString(subj, "tenant_id"),
		"scope":     strings.Join(granted, " "),
		"act":       map[string]string{"sub": claimString(subj, "client_id")},
	})
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(key)
	if err != nil {
		exchangeError(w, http.StatusInternalServerError, "server_error")
		return
	}
	writeJSON(w, map[string]any{
		"access_token":      signed,
		"issued_token_type": tokenTypeAccess,
		"token_type":        "Bearer",
		"expires_in":        max(int(time.Until(exp).Seconds()), 1),
	})
}
