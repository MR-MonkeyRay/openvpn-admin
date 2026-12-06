// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

func TestNewRendererAndLoginRender(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("NewRenderer() error: %v", err)
	}

	rec := httptest.NewRecorder()
	err = r.Render(rec, http.StatusOK, "login.html", map[string]any{
		"PageTitle":      "登录",
		"ActiveNav":      "login",
		"Version":        "v0.2.0",
		"InstanceName":   "server",
		"DatabaseDriver": "sqlite",
		"TLSMode":        "https",
		"CSRFToken":      "tok_test",
		"Username":       "admin",
		"Flashes":        []Flash{{Type: "success", Message: "ready"}},
	})
	if err != nil {
		t.Fatalf("Render(login.html) error: %v", err)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "tok_test") {
		t.Errorf("Render(login.html) status=%d, missing token", rec.Code)
	}
}

func TestViewHelpers(t *testing.T) {
	if got := shortHash("abcdef"); got != "abcdef" {
		t.Errorf("shortHash(short) = %q, want %q", got, "abcdef")
	}
	if got := shortHash("0123456789abcdef"); got != "0123456789ab" {
		t.Errorf("shortHash(long) = %q, want %q", got, "0123456789ab")
	}
	if got := shortHash(""); got != "—" {
		t.Errorf("shortHash(empty) = %q, want %q", got, "—")
	}

	sessions := []model.VPNSession{
		{BytesIn: 1024, BytesOut: 2048},
		{BytesIn: 512, BytesOut: 1024},
	}
	if got := sumSessionBytesIn(sessions); got != 1536 {
		t.Errorf("sumSessionBytesIn = %d, want 1536", got)
	}
	if got := sumSessionBytesOut(sessions); got != 3072 {
		t.Errorf("sumSessionBytesOut = %d, want 3072", got)
	}

	if got := formatProfileFormat(model.FormatInlineOVPN); got != ".ovpn" {
		t.Errorf("formatProfileFormat(inline_ovpn) = %q, want .ovpn", got)
	}
	if got := statusTone("active"); got != "is-ok" {
		t.Errorf("statusTone(active) = %q, want is-ok", got)
	}
	if got := statusLabel("running"); got != "运行中" {
		t.Errorf("statusLabel(running) = %q, want 运行中", got)
	}
	if !strings.HasPrefix(avatarTone("alice"), "av-") {
		t.Errorf("avatarTone(alice) = %q, want av-*", avatarTone("alice"))
	}
}
