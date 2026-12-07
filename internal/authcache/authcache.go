// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package authcache synchronizes the standalone SQLite authentication snapshot
// mounted read-only by OpenVPN's auth-user-pass-verify hook, and validates
// client credentials against either SQLite or MySQL 5.7+.
package authcache

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql" // Register MySQL driver for direct MySQL auth verification.
	_ "modernc.org/sqlite"             // Register pure-Go SQLite driver.

	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

const isoTimeLayout = "2006-01-02T15:04:05.000Z"

// ErrMissingCredentials indicates that a via-file credential payload was empty
// or malformed.
var ErrMissingCredentials = errors.New("credentials file missing username or password lines")

// VerifyResult reports the outcome of an OpenVPN username/password check.
type VerifyResult struct {
	OK       bool             `json:"ok"`
	UserID   string           `json:"userId,omitempty"`
	Username string           `json:"username,omitempty"`
	Reason   model.AuthReason `json:"reason"`
}

// SnapshotWriter maintains the standalone SQLite auth-cache.db file mounted
// read-only into the OpenVPN server container.
type SnapshotWriter struct {
	db *sql.DB
}

// OpenSnapshotWriter opens or creates the SQLite authentication snapshot at path.
func OpenSnapshotWriter(path string) (*SnapshotWriter, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("auth cache path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create auth cache dir: %w", err)
	}
	// Use journal_mode(DELETE) instead of WAL so processes mounting the
	// directory read-only (:ro) can query auth-cache.db without creating
	// -wal/-shm sidecar files.
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open auth cache sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	w := &SnapshotWriter{db: db}
	if err := w.Init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return w, nil
}

// Init ensures the auth_cache table exists in the SQLite snapshot database.
func (w *SnapshotWriter) Init(ctx context.Context) error {
	_, err := w.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS auth_cache (
			user_id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			status TEXT NOT NULL,
			expires_at TEXT,
			exported_at TEXT NOT NULL
		)
	`)
	if err != nil {
		return fmt.Errorf("init auth_cache table: %w", err)
	}
	return nil
}

// Close closes the SQLite snapshot writer handle.
func (w *SnapshotWriter) Close() error {
	if w == nil || w.db == nil {
		return nil
	}
	return w.db.Close()
}

// SyncUser upserts a single user's authentication projection into auth-cache.db.
func (w *SnapshotWriter) SyncUser(ctx context.Context, user *model.User, now time.Time) error {
	if w == nil || w.db == nil {
		return nil
	}
	var exp any
	if user.ExpiresAt != nil && !user.ExpiresAt.IsZero() {
		exp = user.ExpiresAt.UTC().Format(isoTimeLayout)
	}
	_, err := w.db.ExecContext(
		ctx,
		`INSERT INTO auth_cache (user_id, username, password_hash, status, expires_at, exported_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET
		   username = excluded.username,
		   password_hash = excluded.password_hash,
		   status = excluded.status,
		   expires_at = excluded.expires_at,
		   exported_at = excluded.exported_at`,
		user.ID,
		user.Username,
		user.PasswordHash,
		string(user.Status),
		exp,
		now.UTC().Format(isoTimeLayout),
	)
	if err != nil {
		return fmt.Errorf("sync user %q to auth_cache: %w", user.Username, err)
	}
	return nil
}

// Reconcile replaces the entire auth-cache.db contents atomically inside a
// transaction so it matches entries from the primary database.
func (w *SnapshotWriter) Reconcile(ctx context.Context, entries []model.AuthCacheEntry) error {
	if w == nil || w.db == nil {
		return nil
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin auth_cache reconcile tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_cache`); err != nil {
		return fmt.Errorf("clear auth_cache: %w", err)
	}
	for _, e := range entries {
		var exp any
		if e.ExpiresAt != nil && !e.ExpiresAt.IsZero() {
			exp = e.ExpiresAt.UTC().Format(isoTimeLayout)
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO auth_cache (user_id, username, password_hash, status, expires_at, exported_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			e.UserID,
			e.Username,
			e.PasswordHash,
			string(e.Status),
			exp,
			e.ExportedAt.UTC().Format(isoTimeLayout),
		); err != nil {
			return fmt.Errorf("insert reconciled auth_cache entry %q: %w", e.Username, err)
		}
	}
	return tx.Commit()
}

// ReadCredentialsFile reads a two-line OpenVPN via-file credential payload
// ("<username>\n<password>\n").
func ReadCredentialsFile(path string) (username, password string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read credentials file: %w", err)
	}
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.SplitN(normalized, "\n", 3)
	if len(lines) < 2 {
		return "", "", ErrMissingCredentials
	}
	username = strings.TrimSpace(lines[0])
	password = lines[1]
	if username == "" || password == "" {
		return "", "", ErrMissingCredentials
	}
	return username, password, nil
}

// VerifySQLiteFile validates credentialsFile against a read-only SQLite
// auth-cache.db file at cachePath.
func VerifySQLiteFile(ctx context.Context, cachePath, credentialsFile string, now time.Time) (VerifyResult, error) {
	if _, err := os.Stat(cachePath); err != nil {
		return VerifyResult{}, fmt.Errorf("stat sqlite auth cache: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", filepath.ToSlash(cachePath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open readonly sqlite auth cache: %w", err)
	}
	defer db.Close()

	return VerifyWithDB(ctx, db, credentialsFile, now)
}

// VerifyMySQLFile validates credentialsFile against a MySQL 5.7+ auth_cache
// table using dsn.
func VerifyMySQLFile(ctx context.Context, dsn, credentialsFile string, now time.Time) (VerifyResult, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open mysql auth cache: %w", err)
	}
	defer db.Close()

	return VerifyWithDB(ctx, db, credentialsFile, now)
}

// VerifyWithDB checks the credentials stored in credentialsFile against the
// auth_cache table of db. Empty or malformed credential files return a
// non-OK VerifyResult with model.ReasonInvalidPassword and a nil error.
func VerifyWithDB(ctx context.Context, db *sql.DB, credentialsFile string, now time.Time) (VerifyResult, error) {
	username, password, err := ReadCredentialsFile(credentialsFile)
	if err != nil {
		if errors.Is(err, ErrMissingCredentials) {
			return VerifyResult{OK: false, Reason: model.ReasonInvalidPassword}, nil
		}
		return VerifyResult{}, err
	}

	var (
		entry      model.AuthCacheEntry
		statusStr  string
		exportedAt string
		expiresAt  sql.NullString
	)
	err = db.QueryRowContext(
		ctx,
		`SELECT user_id, username, password_hash, status, expires_at, exported_at
		   FROM auth_cache WHERE username = ?`,
		username,
	).Scan(&entry.UserID, &entry.Username, &entry.PasswordHash, &statusStr, &expiresAt, &exportedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VerifyResult{OK: false, Reason: model.ReasonUserNotFound}, nil
		}
		return VerifyResult{}, fmt.Errorf("query auth_cache: %w", err)
	}
	entry.Status = model.UserStatus(statusStr)
	if expiresAt.Valid && strings.TrimSpace(expiresAt.String) != "" {
		if parsed, pErr := parseFlexTime(expiresAt.String); pErr == nil {
			entry.ExpiresAt = &parsed
		}
	}

	if ok, reason := entry.CanAuthenticate(now); !ok {
		return VerifyResult{OK: false, UserID: entry.UserID, Username: entry.Username, Reason: reason}, nil
	}
	if !crypto.VerifyPassword(password, entry.PasswordHash) {
		return VerifyResult{OK: false, UserID: entry.UserID, Username: entry.Username, Reason: model.ReasonInvalidPassword}, nil
	}
	return VerifyResult{
		OK:       true,
		UserID:   entry.UserID,
		Username: entry.Username,
		Reason:   model.ReasonOK,
	}, nil
}

func parseFlexTime(raw string) (time.Time, error) {
	if t, err := time.Parse(isoTimeLayout, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}
