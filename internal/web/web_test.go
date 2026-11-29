// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
