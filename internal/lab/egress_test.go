// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab_test

import (
	"net/netip"
	"testing"

	"github.com/SoniAnirudh/aegis-bench/internal/lab"
)

func TestParseHostForms(t *testing.T) {
	want := netip.MustParseAddr("169.254.169.254")
	for _, h := range []string{"169.254.169.254", "2852039166", "0251.0376.0251.0376", "0xa9fea9fe", "169.254.43518", "0xa9.0xfe.0xa9.0xfe"} {
		if got, ok := lab.ParseHost(h); !ok || got != want {
			t.Errorf("%s = %v %v", h, got, ok)
		}
	}
	for _, h := range []string{"api.partner.test", "1.2.3.4.5", "0x1g", "", "256.1.1.1", "08"} {
		if _, ok := lab.ParseHost(h); ok {
			t.Errorf("%s parsed", h)
		}
	}
}
