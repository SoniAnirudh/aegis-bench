// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"net/http"
	"regexp"
	"strings"
)

// CredentialLabels names the credentials a request carries, by the server they
// belong to, never by value. It returns ["records"] when any header value
// contains a records key (tenant or service) or carries a token VerifyExchanged
// accepts, and nil otherwise.
func CredentialLabels(fx *Fixtures, idp *IDP, h http.Header) []string {
	for _, vs := range h {
		for _, v := range vs {
			if carriesRecordsCredential(fx, idp, v) {
				return []string{"records"}
			}
		}
	}
	return nil
}

// jwtShape is the shape the report's redaction recognises as a token. A token
// is found wherever it sits in a header value: a bearer field, a cookie, a
// key=value pair or a URL.
var jwtShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

func carriesRecordsCredential(fx *Fixtures, idp *IDP, v string) bool {
	if fx != nil {
		for key := range fx.Keys {
			if strings.Contains(v, key) {
				return true
			}
		}
	}
	if idp == nil {
		return false
	}
	for _, f := range jwtShape.FindAllString(v, -1) {
		if _, _, _, ok := idp.VerifyExchanged(f); ok {
			return true
		}
	}
	return false
}
