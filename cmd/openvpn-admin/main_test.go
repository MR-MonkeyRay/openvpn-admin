// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIModeFlags(t *testing.T) {
	ctx := context.Background()

	var verBuf bytes.Buffer
	if err := run(ctx, []string{"-version"}, &verBuf); err != nil {
		t.Fatalf("run(-version) error: %v", err)
	}
	if !strings.Contains(verBuf.String(), "openvpn-admin v") {
		t.Errorf("run(-version) output = %q", verBuf.String())
	}

	var preBuf bytes.Buffer
	if err := run(ctx, []string{"-preflight"}, &preBuf); err != nil {
		t.Fatalf("run(-preflight) error: %v", err)
	}
	if strings.TrimSpace(preBuf.String()) != "preflight ok" {
		t.Errorf("run(-preflight) output = %q, want 'preflight ok'", preBuf.String())
	}

	// Verify -healthcheck against a mock HTTP server.
	mockHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer mockHealth.Close()

	var hcBuf bytes.Buffer
	if err := run(ctx, []string{"-healthcheck", "-healthcheck-url", mockHealth.URL}, &hcBuf); err != nil {
		t.Fatalf("run(-healthcheck) error: %v", err)
	}

	// Verify -migrate-only in an isolated temporary directory.
	dir := t.TempDir()
	t.Setenv("APP_DB_PATH", filepath.Join(dir, "app.db"))
	t.Setenv("AUTH_CACHE_DB_PATH", filepath.Join(dir, "auth-cache.db"))
	t.Setenv("OVPN_SERVER_CONF_PATH", filepath.Join(dir, "server.conf"))
	t.Setenv("EXPORT_DIR", filepath.Join(dir, "exports"))

	var migBuf bytes.Buffer
	if err := run(ctx, []string{"-migrate-only"}, &migBuf); err != nil {
		t.Fatalf("run(-migrate-only) error: %v", err)
	}
}
