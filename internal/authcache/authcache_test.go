// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package authcache

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

func TestSnapshotWriterAndVerifySQLiteFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "auth-cache.db")

	writer, err := OpenSnapshotWriter(cachePath)
	if err != nil {
		t.Fatalf("OpenSnapshotWriter() error: %v", err)
	}
	defer writer.Close()

	hash, err := crypto.HashPassword("vpn-secret-123")
	if err != nil {
		t.Fatalf("HashPassword() error: %v", err)
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	user := &model.User{
		ID:           "usr_carol",
		Username:     "carol",
		PasswordHash: hash,
		Role:         model.RoleUser,
		Status:       model.StatusActive,
	}
	if err := writer.SyncUser(ctx, user, now); err != nil {
		t.Fatalf("SyncUser() error: %v", err)
	}

	credFile := filepath.Join(dir, "cred.txt")
	_ = os.WriteFile(credFile, []byte("carol\nvpn-secret-123\n"), 0o600)

	res, err := VerifySQLiteFile(ctx, cachePath, credFile, now)
	if err != nil {
		t.Fatalf("VerifySQLiteFile() error: %v", err)
	}
	if !res.OK || res.Reason != model.ReasonOK || res.Username != "carol" {
		t.Errorf("VerifySQLiteFile(valid) = %+v, want OK", res)
	}

	// Wrong password.
	_ = os.WriteFile(credFile, []byte("carol\nwrong-pass\n"), 0o600)
	res, err = VerifySQLiteFile(ctx, cachePath, credFile, now)
	if err != nil || res.OK || res.Reason != model.ReasonInvalidPassword {
		t.Errorf("VerifySQLiteFile(wrong pass) = (%+v, %v), want INVALID_PASSWORD", res, err)
	}

	// Disabled status.
	user.Status = model.StatusDisabled
	_ = writer.SyncUser(ctx, user, now)
	_ = os.WriteFile(credFile, []byte("carol\nvpn-secret-123\n"), 0o600)
	res, err = VerifySQLiteFile(ctx, cachePath, credFile, now)
	if err != nil || res.OK || res.Reason != model.ReasonUserDisabled {
		t.Errorf("VerifySQLiteFile(disabled) = (%+v, %v), want USER_DISABLED", res, err)
	}

	// Expired account.
	expired := now.Add(-time.Minute)
	user.Status = model.StatusActive
	user.ExpiresAt = &expired
	_ = writer.SyncUser(ctx, user, now)
	res, err = VerifySQLiteFile(ctx, cachePath, credFile, now)
	if err != nil || res.OK || res.Reason != model.ReasonUserExpired {
		t.Errorf("VerifySQLiteFile(expired) = (%+v, %v), want USER_EXPIRED", res, err)
	}
}
