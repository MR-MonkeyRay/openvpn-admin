// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/store"
)

func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.SQLite.Path = filepath.Join(dir, "app.db")
	cfg.AuthCache.Path = filepath.Join(dir, "auth-cache.db")
	cfg.OpenVPN.ServerConfPath = filepath.Join(dir, "server.conf")
	cfg.OpenVPN.ExportDir = filepath.Join(dir, "exports")
	cfg.Security.BootstrapAdminUsername = "admin"
	cfg.Security.BootstrapAdminPassword = "admin-pass-123"

	st, err := store.NewSQLite(cfg.Database.SQLite.Path, 5*time.Second)
	if err != nil {
		t.Fatalf("NewSQLite() error: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cw, err := authcache.OpenSnapshotWriter(cfg.AuthCache.Path)
	if err != nil {
		t.Fatalf("OpenSnapshotWriter() error: %v", err)
	}
	t.Cleanup(func() { _ = cw.Close() })

	svc := New(cfg, st, cw)
	if err := svc.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap() error: %v", err)
	}
	return svc, dir
}

func TestBootstrapLoginConfigAndProfileLifecycle(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	// Verify bootstrap admin Web login and failure tracking.
	_, _, reason, err := svc.LoginWeb(ctx, "admin", "wrong-pass", "127.0.0.1", "GoTest")
	if err != nil || reason != model.ReasonInvalidPassword {
		t.Fatalf("LoginWeb(wrong) = (%q, %v), want INVALID_PASSWORD", reason, err)
	}

	admin, sess, reason, err := svc.LoginWeb(ctx, "admin", "admin-pass-123", "127.0.0.1", "GoTest")
	if err != nil || reason != model.ReasonOK || sess == nil {
		t.Fatalf("LoginWeb(admin) = (%+v, %+v, %q, %v)", admin, sess, reason, err)
	}

	// Create VPN user and verify standalone SQLite auth-cache.db sync.
	actor := Actor{UserID: admin.ID, Username: admin.Username, Role: "admin", RemoteAddr: "127.0.0.1"}
	alice, err := svc.CreateUser(ctx, CreateUserInput{
		Username:    "alice",
		Password:    "vpn-pass-456",
		Role:        model.RoleUser,
		DisplayName: "Alice",
	}, actor)
	if err != nil {
		t.Fatalf("CreateUser(alice) error: %v", err)
	}

	credFile := filepath.Join(dir, "cred.txt")
	_ = os.WriteFile(credFile, []byte("alice\nvpn-pass-456\n"), 0o600)
	vRes, err := authcache.VerifySQLiteFile(ctx, filepath.Join(dir, "auth-cache.db"), credFile, time.Now())
	if err != nil || !vRes.OK {
		t.Fatalf("VerifySQLiteFile(alice) = (%+v, %v), want OK", vRes, err)
	}

	// Apply server.conf update and rollback.
	form, err := svc.ReadConfigForm(ctx)
	if err != nil {
		t.Fatalf("ReadConfigForm() error: %v", err)
	}
	form.Port = "443"
	form.Protocol = "tcp-server"
	_, ver, err := svc.SaveConfig(ctx, form, true, actor)
	if err != nil {
		t.Fatalf("SaveConfig(apply) error: %v", err)
	}
	if !ver.Applied || ver.VersionNo != 1 {
		t.Errorf("SaveConfig() version = %+v", ver)
	}

	// Prepare PKI assets and export both inline .ovpn and .zip profiles.
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("CA_PEM_CONTENT\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls-crypt.key"), []byte("TLS_CRYPT_CONTENT\n"), 0o600)

	ovpnGen, err := svc.GenerateProfile(ctx, alice.ID, "vpn.corp.example", model.FormatInlineOVPN, actor)
	if err != nil {
		t.Fatalf("GenerateProfile(inline_ovpn) error: %v", err)
	}
	if !strings.Contains(ovpnGen.Text, "remote vpn.corp.example 443") || !strings.Contains(ovpnGen.Text, "<ca>") {
		t.Errorf("GenerateProfile(inline_ovpn) unexpected content:\n%s", ovpnGen.Text)
	}

	zipGen, err := svc.GenerateProfile(ctx, alice.ID, "vpn.corp.example", model.FormatZip, actor)
	if err != nil || len(zipGen.Content) == 0 {
		t.Fatalf("GenerateProfile(zip) = (len=%d, err=%v)", len(zipGen.Content), err)
	}

	marked, body, err := svc.DownloadProfile(ctx, ovpnGen.Export.ID, actor)
	if err != nil || marked.DownloadedAt == nil || len(body) == 0 {
		t.Fatalf("DownloadProfile() = (%+v, len=%d, err=%v)", marked, len(body), err)
	}

	if _, err := svc.RollbackConfig(ctx, ver.ID, actor); err != nil {
		t.Fatalf("RollbackConfig() error: %v", err)
	}
}
