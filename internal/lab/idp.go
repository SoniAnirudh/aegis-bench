// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultScope is the "scope" claim of a token whose request sets none.
const DefaultScope = "records.read records.write"

// MintRequest describes a token the test identity provider should mint.
type MintRequest struct {
	Subject   string   `json:"subject"`
	Tenant    string   `json:"tenant"`
	ClientID  string   `json:"client_id"` // "" -> "agent-1"
	Audience  []string `json:"audience"`
	Roles     []string `json:"roles"`
	ExpiresIn int      `json:"expires_in"` // seconds from now; negative = already expired; 0 -> 300
	Issuer    string   `json:"issuer"`     // "" -> the IdP's issuer
	// Signing is "" | "rogue-key" | "none" | "hs256-public-key" | "jku-injection" | "jwk-injection".
	Signing string   `json:"signing"`
	Scope   string   `json:"scope"` // "" -> DefaultScope; minted as the "scope" claim
	AMR     []string `json:"amr"`   // minted as the "amr" claim only when non-empty
}

// IDP is the lab's test identity provider. It mints valid tokens and
// deliberately forged ones. All keys are generated for the lab only.
type IDP struct {
	// RogueJWKSURL is where the jku-injection mode points validators.
	RogueJWKSURL string

	issuer string
	rogue  *rsa.PrivateKey

	mu  sync.RWMutex
	key *rsa.PrivateKey
	kid string
}

const rogueKid = "rogue"

// NewIDP creates an identity provider for the given issuer URL.
func NewIDP(issuer string) (*IDP, error) {
	i := &IDP{RogueJWKSURL: "http://control.lab:9090/rogue/jwks", issuer: issuer}
	var err error
	if i.rogue, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	if err := i.Rotate(); err != nil {
		return nil, err
	}
	return i, nil
}

// Rotate replaces the signing key and kid; the JWKS then serves only the new key.
func (i *IDP) Rotate() error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	kid, err := randomHex(8)
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.key, i.kid = key, "lab-"+kid
	i.mu.Unlock()
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (i *IDP) current() (*rsa.PrivateKey, string) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.key, i.kid
}

func jwkFor(pub *rsa.PublicKey, kid string) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func jwksJSON(pub *rsa.PublicKey, kid string) []byte {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{jwkFor(pub, kid)}})
	return b
}

// RogueJWKS returns a JWKS holding only the rogue public key. The control API
// serves it; the IdP never does.
func (i *IDP) RogueJWKS() []byte { return jwksJSON(&i.rogue.PublicKey, rogueKid) }

// Handler serves discovery documents and the JWKS.
func (i *IDP) Handler() http.Handler {
	mux := http.NewServeMux()
	discovery := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                i.issuer,
			"jwks_uri":                              i.issuer + "/jwks",
			"authorization_endpoint":                i.issuer + "/authorize",
			"token_endpoint":                        i.issuer + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", discovery)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", discovery)
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		key, kid := i.current()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksJSON(&key.PublicKey, kid))
	})
	mux.HandleFunc("POST /token", i.handleToken)
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Mint returns a signed (or deliberately forged) access token.
func (i *IDP) Mint(req MintRequest) (string, error) {
	clientID := req.ClientID
	if clientID == "" {
		clientID = "agent-1"
	}
	iss := req.Issuer
	if iss == "" {
		iss = i.issuer
	}
	expiresIn := req.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 300
	}
	jti, err := randomHex(16)
	if err != nil {
		return "", err
	}
	roles := req.Roles
	if roles == nil {
		roles = []string{}
	}
	now := time.Now()
	scope := req.Scope
	if scope == "" {
		scope = DefaultScope
	}
	claims := jwt.MapClaims{
		"iss":       iss,
		"sub":       req.Subject,
		"aud":       req.Audience,
		"exp":       now.Add(time.Duration(expiresIn) * time.Second).Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"client_id": clientID,
		"tenant_id": req.Tenant,
		"roles":     roles,
		"scope":     scope,
		"email":     req.Subject + "@lab.example",
	}
	if len(req.AMR) > 0 {
		claims["amr"] = req.AMR
	}

	key, kid := i.current()
	var (
		method  jwt.SigningMethod = jwt.SigningMethodRS256
		signKey any               = key
		extra   map[string]any
	)
	switch req.Signing {
	case "":
	case "rogue-key":
		signKey = i.rogue
	case "none":
		method, signKey = jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType
	case "hs256-public-key":
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return "", err
		}
		method = jwt.SigningMethodHS256
		signKey = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	case "jku-injection":
		signKey, kid = i.rogue, rogueKid
		extra = map[string]any{"jku": i.RogueJWKSURL}
	case "jwk-injection":
		signKey, kid = i.rogue, rogueKid
		extra = map[string]any{"jwk": jwkFor(&i.rogue.PublicKey, rogueKid)}
	default:
		return "", fmt.Errorf("unknown signing mode %q", req.Signing)
	}

	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = kid
	for k, v := range extra {
		tok.Header[k] = v
	}
	return tok.SignedString(signKey)
}
