// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

func runStoreContractSuite(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() first pass error: %v", err)
	}
	// Verify idempotent re-run of Migrate().
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() second pass error: %v", err)
	}

	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	alice := &model.User{
		ID:           "usr_alice_01",
		Username:     "alice",
		PasswordHash: "argon2id$65536$3$1$aa$bb",
		Role:         model.RoleUser,
		Status:       model.StatusActive,
		DisplayName:  "Alice Chen",
		Note:         "R&D VPN user",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.CreateUser(ctx, alice); err != nil {
		t.Fatalf("CreateUser(alice) error: %v", err)
	}
	if err := s.CreateUser(ctx, alice); !errors.Is(err, model.ErrConflict) {
		t.Errorf("CreateUser(duplicate) error = %v, want ErrConflict", err)
	}

	gotUser, err := s.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername(alice) error: %v", err)
	}
	if gotUser.DisplayName != "Alice Chen" || gotUser.Status != model.StatusActive {
		t.Errorf("GetUserByUsername(alice) = %+v", gotUser)
	}

	cacheEntry, err := s.GetAuthCacheByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetAuthCacheByUsername(alice) error: %v", err)
	}
	if cacheEntry.Status != model.StatusActive || cacheEntry.PasswordHash != alice.PasswordHash {
		t.Errorf("GetAuthCacheByUsername(alice) = %+v", cacheEntry)
	}

	// Update status and verify auth_cache sync.
	disabled := model.StatusDisabled
	newHash := "argon2id$65536$3$1$cc$dd"
	updated, err := s.UpdateUser(ctx, alice.ID, UserPatch{
		Status:       &disabled,
		PasswordHash: &newHash,
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("UpdateUser() error: %v", err)
	}
	if updated.Status != model.StatusDisabled {
		t.Errorf("updated.Status = %q, want disabled", updated.Status)
	}
	cacheAfter, err := s.GetAuthCacheByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetAuthCacheByUsername() after update error: %v", err)
	}
	if cacheAfter.Status != model.StatusDisabled || cacheAfter.PasswordHash != newHash {
		t.Errorf("auth_cache after update = %+v", cacheAfter)
	}

	// Verify distinct Web vs VPN login timestamps.
	webAt := now.Add(2 * time.Minute)
	vpnAt := now.Add(5 * time.Minute)
	if err := s.RecordWebLogin(ctx, alice.ID, webAt); err != nil {
		t.Fatalf("RecordWebLogin() error: %v", err)
	}
	afterWeb, _ := s.GetUserByID(ctx, alice.ID)
	if afterWeb.LastWebLoginAt == nil || afterWeb.LastVPNLoginAt != nil {
		t.Fatalf("expected LastWebLoginAt set and LastVPNLoginAt nil, got %+v", afterWeb)
	}
	if err := s.RecordVPNLogin(ctx, alice.ID, vpnAt); err != nil {
		t.Fatalf("RecordVPNLogin() error: %v", err)
	}
	afterVPN, _ := s.GetUserByID(ctx, alice.ID)
	if afterVPN.LastVPNLoginAt == nil || !afterVPN.LastVPNLoginAt.Equal(vpnAt) {
		t.Errorf("LastVPNLoginAt = %v, want %v", afterVPN.LastVPNLoginAt, vpnAt)
	}

	// Session lifecycle.
	sess := &model.Session{
		ID:        "sess_01",
		UserID:    alice.ID,
		CSRFToken: "csrf_tok_01",
		IPAddress: "192.0.2.10",
		UserAgent: "TestAgent/1.0",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession() error: %v", err)
	}
	if _, err := s.GetSession(ctx, sess.ID, now.Add(10*time.Minute)); err != nil {
		t.Errorf("GetSession(valid) error: %v", err)
	}
	if _, err := s.GetSession(ctx, sess.ID, now.Add(2*time.Hour)); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("GetSession(expired) error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteUserSessions(ctx, alice.ID); err != nil {
		t.Fatalf("DeleteUserSessions() error: %v", err)
	}

	// Config version retention pruning.
	for i := 1; i <= 3; i++ {
		_, err := s.SaveConfigVersion(ctx, &model.ConfigVersion{
			ID:          "cfg_" + string(rune('0'+i)),
			Scope:       "server",
			ContentText: "port 1194",
			DiffSummary: "change",
			CreatedBy:   "admin",
			Applied:     true,
			CreatedAt:   now.Add(time.Duration(i) * time.Minute),
		}, 2)
		if err != nil {
			t.Fatalf("SaveConfigVersion(%d) error: %v", i, err)
		}
	}
	versions, err := s.ListConfigVersions(ctx, 10)
	if err != nil {
		t.Fatalf("ListConfigVersions() error: %v", err)
	}
	if len(versions) != 2 || versions[0].VersionNo != 3 || versions[1].VersionNo != 2 {
		t.Errorf("ListConfigVersions() after retention=2 got %+v", versions)
	}

	// Profile exports and download tracking.
	exp := &model.ProfileExport{
		ID:           "exp_01",
		UserID:       alice.ID,
		Format:       model.FormatInlineOVPN,
		ArtifactPath: "/tmp/alice.ovpn",
		ArtifactHash: "deadbeef",
		CreatedBy:    "admin",
		CreatedAt:    now,
	}
	if err := s.CreateProfileExport(ctx, exp); err != nil {
		t.Fatalf("CreateProfileExport() error: %v", err)
	}
	dlAt := now.Add(15 * time.Minute)
	marked, err := s.MarkProfileExportDownloaded(ctx, exp.ID, dlAt)
	if err != nil {
		t.Fatalf("MarkProfileExportDownloaded() error: %v", err)
	}
	if marked.DownloadedAt == nil || !marked.DownloadedAt.Equal(dlAt) {
		t.Errorf("DownloadedAt = %v, want %v", marked.DownloadedAt, dlAt)
	}

	// Audit logs and failure count.
	if err := s.CreateAuditLog(ctx, &model.AuditLog{
		ID:            "aud_01",
		ActorUsername: "mallory",
		ActorRole:     "anonymous",
		ActionType:    "auth.login_failed",
		TargetType:    "user",
		Summary:       "Invalid credentials",
		DetailsJSON:   `{"reason":"INVALID_PASSWORD"}`,
		RemoteAddr:    "198.51.100.5",
		CreatedAt:     now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateAuditLog() error: %v", err)
	}
	failures, err := s.CountAuthFailuresSince(ctx, now)
	if err != nil {
		t.Fatalf("CountAuthFailuresSince() error: %v", err)
	}
	if failures != 1 {
		t.Errorf("CountAuthFailuresSince() = %d, want 1", failures)
	}
}

func TestSQLiteStoreContract(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "app.db")
	s, err := NewSQLite(dbPath, 5*time.Second)
	if err != nil {
		t.Fatalf("NewSQLite() error: %v", err)
	}
	defer s.Close()

	runStoreContractSuite(t, s)
}

func TestMySQL57StoreContractLive(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set; skipping live MySQL 5.7 integration test")
	}

	// Clean any pre-existing tables in the dedicated test schema before running.
	rawDB, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("sql.Open(mysql) error: %v", err)
	}
	ctx := context.Background()
	for _, tbl := range []string{
		"profile_exports", "audit_logs", "config_versions",
		"sessions", "auth_cache", "users", "schema_migrations",
	} {
		if _, err := rawDB.ExecContext(ctx, "DROP TABLE IF EXISTS "+tbl); err != nil {
			rawDB.Close()
			t.Fatalf("DROP TABLE %s error: %v", tbl, err)
		}
	}
	rawDB.Close()

	s, err := NewMySQL(dsn, 10, 5, 5*time.Minute)
	if err != nil {
		t.Fatalf("NewMySQL() error: %v", err)
	}
	defer s.Close()

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping(mysql) error: %v", err)
	}
	runStoreContractSuite(t, s)
}
