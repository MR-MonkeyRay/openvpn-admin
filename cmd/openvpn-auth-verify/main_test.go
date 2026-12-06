// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

func TestExecuteExitCodes(t *testing.T) {
	ctx := context.Background()
	var out, errBuf bytes.Buffer

	// Missing credentials file -> EX_USAGE (64).
	if got := execute(ctx, nil, &out, &errBuf); got != exitUsage {
		t.Errorf("execute(no args) = %d, want %d", got, exitUsage)
	}

	// Unreadable SQLite cache -> EX_SOFTWARE (70).
	dir := t.TempDir()
	credFile := filepath.Join(dir, "cred.txt")
	_ = os.WriteFile(credFile, []byte("alice\nsecret\n"), 0o600)
	if got := execute(ctx, []string{"-cache-path", filepath.Join(dir, "missing.db"), credFile}, &out, &errBuf); got != exitSoftware {
		t.Errorf("execute(missing db) = %d, want %d", got, exitSoftware)
	}

	// Populate valid cache and verify exitSuccess (0) vs exitRejected (1).
	cachePath := filepath.Join(dir, "auth-cache.db")
	writer, err := authcache.OpenSnapshotWriter(cachePath)
	if err != nil {
		t.Fatalf("OpenSnapshotWriter() error: %v", err)
	}
	hash, _ := crypto.HashPassword("vpn-pass-789")
	_ = writer.SyncUser(ctx, &model.User{
		ID:           "usr_1",
		Username:     "alice",
		PasswordHash: hash,
		Status:       model.StatusActive,
	}, time.Now().UTC())
	_ = writer.Close()

	_ = os.WriteFile(credFile, []byte("alice\nvpn-pass-789\n"), 0o600)
	if got := execute(ctx, []string{"-cache-path", cachePath, credFile}, &out, &errBuf); got != exitSuccess {
		t.Errorf("execute(valid creds) = %d, want %d (stderr=%s)", got, exitSuccess, errBuf.String())
	}

	_ = os.WriteFile(credFile, []byte("alice\nwrong-pass\n"), 0o600)
	if got := execute(ctx, []string{"-cache-path", cachePath, credFile}, &out, &errBuf); got != exitRejected {
		t.Errorf("execute(wrong pass) = %d, want %d", got, exitRejected)
	}
}
