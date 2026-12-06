// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite" // Register pure-Go "sqlite" database/sql driver.

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

const isoTimeLayout = "2006-01-02T15:04:05.000Z"

// SQLStore implements Store on top of database/sql for SQLite and MySQL 5.7+.
type SQLStore struct {
	db      *sql.DB
	dialect Dialect
}

// NewSQLite opens a pure-Go SQLite database file at path with WAL journaling
// and busy timeout enabled.
func NewSQLite(path string, busyTimeout time.Duration) (*SQLStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("sqlite path must not be empty")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create sqlite parent dir: %w", err)
		}
	}
	ms := busyTimeout.Milliseconds()
	if ms <= 0 {
		ms = 5000
	}
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path, ms)
	if strings.Contains(path, "?") {
		dsn = path
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// Serialize concurrent writers cleanly inside a single Go process.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	return &SQLStore{db: db, dialect: DialectSQLite}, nil
}

// NewMySQL opens a MySQL 5.7+ connection pool using the supplied DSN.
func NewMySQL(dsn string, maxOpen, maxIdle int, maxLifetime time.Duration) (*SQLStore, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("mysql dsn must not be empty")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	if maxOpen > 0 {
		db.SetMaxOpenConns(maxOpen)
	}
	if maxIdle >= 0 {
		db.SetMaxIdleConns(maxIdle)
	}
	if maxLifetime > 0 {
		db.SetConnMaxLifetime(maxLifetime)
	}
	return &SQLStore{db: db, dialect: DialectMySQL}, nil
}

// Dialect returns the configured SQL dialect.
func (s *SQLStore) Dialect() Dialect {
	return s.dialect
}

// Ping verifies database connectivity.
func (s *SQLStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Close closes the underlying connection pool.
func (s *SQLStore) Close() error {
	return s.db.Close()
}

// Migrate creates the schema_migrations tracking table and executes any
// pending versioned migrations in ascending order.
func (s *SQLStore) Migrate(ctx context.Context) error {
	var initTable string
	var migrations []migration

	switch s.dialect {
	case DialectSQLite:
		initTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL
		)`
		migrations = sqliteMigrations
	case DialectMySQL:
		initTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
			version INT NOT NULL PRIMARY KEY,
			applied_at VARCHAR(32) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`
		migrations = mysqlMigrations
	default:
		return fmt.Errorf("unsupported dialect %q", s.dialect)
	}

	if _, err := s.db.ExecContext(ctx, initTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		var existing int
		err := s.db.QueryRowContext(ctx, `SELECT version FROM schema_migrations WHERE version = ?`, m.version).Scan(&existing)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check migration version %d: %w", m.version, err)
		}

		for idx, stmt := range m.statements {
			if _, err := s.db.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("execute migration %d statement %d: %w", m.version, idx+1, err)
			}
		}

		if _, err := s.db.ExecContext(
			ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			m.version,
			formatTime(time.Now()),
		); err != nil && !isDuplicateErr(err) {
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
	}
	return nil
}

// CreateUser inserts user and atomically upserts its auth_cache projection.
func (s *SQLStore) CreateUser(ctx context.Context, user *model.User) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create user tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO users (
			id, username, password_hash, role, status, display_name, note,
			expires_at, last_web_login_at, last_vpn_login_at,
			last_profile_download_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.ID,
		user.Username,
		user.PasswordHash,
		string(user.Role),
		string(user.Status),
		user.DisplayName,
		user.Note,
		formatOptTime(user.ExpiresAt),
		formatOptTime(user.LastWebLoginAt),
		formatOptTime(user.LastVPNLoginAt),
		formatOptTime(user.LastProfileDownloadAt),
		formatTime(user.CreatedAt),
		formatTime(user.UpdatedAt),
	)
	if err != nil {
		if isDuplicateErr(err) {
			return fmt.Errorf("username %q already exists: %w", user.Username, model.ErrConflict)
		}
		return fmt.Errorf("insert user: %w", err)
	}

	if err := s.upsertAuthCacheTx(ctx, tx, user, user.UpdatedAt); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create user tx: %w", err)
	}
	return nil
}

// GetUserByID fetches a single account by primary key.
func (s *SQLStore) GetUserByID(ctx context.Context, id string) (*model.User, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, username, password_hash, role, status, display_name, note,
		        expires_at, last_web_login_at, last_vpn_login_at,
		        last_profile_download_at, created_at, updated_at
		   FROM users WHERE id = ?`,
		id,
	)
	return scanUser(row)
}

// GetUserByUsername fetches a single account by unique username.
func (s *SQLStore) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, username, password_hash, role, status, display_name, note,
		        expires_at, last_web_login_at, last_vpn_login_at,
		        last_profile_download_at, created_at, updated_at
		   FROM users WHERE username = ?`,
		username,
	)
	return scanUser(row)
}

// ListUsers returns accounts ordered newest first. Soft-deleted accounts are
// excluded unless includeDeleted is true.
func (s *SQLStore) ListUsers(ctx context.Context, includeDeleted bool) ([]model.User, error) {
	query := `SELECT id, username, password_hash, role, status, display_name, note,
	                 expires_at, last_web_login_at, last_vpn_login_at,
	                 last_profile_download_at, created_at, updated_at
	            FROM users`
	var args []any
	if !includeDeleted {
		query += ` WHERE status <> ?`
		args = append(args, string(model.StatusDeleted))
	}
	query += ` ORDER BY created_at DESC, username ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query users: %w", err)
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users: %w", err)
	}
	return users, nil
}

// UpdateUser applies patch to the specified user and refreshes auth_cache in
// the same database transaction.
func (s *SQLStore) UpdateUser(ctx context.Context, id string, patch UserPatch, updatedAt time.Time) (*model.User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin update user tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	current, err := scanUser(tx.QueryRowContext(
		ctx,
		`SELECT id, username, password_hash, role, status, display_name, note,
		        expires_at, last_web_login_at, last_vpn_login_at,
		        last_profile_download_at, created_at, updated_at
		   FROM users WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, err
	}

	if patch.DisplayName != nil {
		current.DisplayName = *patch.DisplayName
	}
	if patch.Role != nil {
		current.Role = *patch.Role
	}
	if patch.Status != nil {
		current.Status = *patch.Status
	}
	if patch.Note != nil {
		current.Note = *patch.Note
	}
	if patch.ClearExpires {
		current.ExpiresAt = nil
	} else if patch.ExpiresAt != nil {
		t := patch.ExpiresAt.UTC()
		current.ExpiresAt = &t
	}
	if patch.PasswordHash != nil {
		current.PasswordHash = *patch.PasswordHash
	}
	current.UpdatedAt = updatedAt.UTC()

	if _, err := tx.ExecContext(
		ctx,
		`UPDATE users
		    SET password_hash = ?, role = ?, status = ?, display_name = ?,
		        note = ?, expires_at = ?, updated_at = ?
		  WHERE id = ?`,
		current.PasswordHash,
		string(current.Role),
		string(current.Status),
		current.DisplayName,
		current.Note,
		formatOptTime(current.ExpiresAt),
		formatTime(current.UpdatedAt),
		id,
	); err != nil {
		return nil, fmt.Errorf("update user %q: %w", id, err)
	}

	if err := s.upsertAuthCacheTx(ctx, tx, current, current.UpdatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit update user tx: %w", err)
	}
	return current, nil
}

// RecordWebLogin updates last_web_login_at without altering VPN login metrics.
func (s *SQLStore) RecordWebLogin(ctx context.Context, id string, at time.Time) error {
	ts := formatTime(at)
	res, err := s.db.ExecContext(
		ctx,
		`UPDATE users SET last_web_login_at = ?, updated_at = ? WHERE id = ?`,
		ts, ts, id,
	)
	if err != nil {
		return fmt.Errorf("record web login: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return model.ErrNotFound
	}
	return nil
}

// RecordVPNLogin updates last_vpn_login_at when an OpenVPN session authenticates.
func (s *SQLStore) RecordVPNLogin(ctx context.Context, id string, at time.Time) error {
	ts := formatTime(at)
	res, err := s.db.ExecContext(
		ctx,
		`UPDATE users SET last_vpn_login_at = ?, updated_at = ? WHERE id = ?`,
		ts, ts, id,
	)
	if err != nil {
		return fmt.Errorf("record vpn login: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return model.ErrNotFound
	}
	return nil
}

// GetAuthCacheByUsername fetches the auth_cache row for username.
func (s *SQLStore) GetAuthCacheByUsername(ctx context.Context, username string) (*model.AuthCacheEntry, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT user_id, username, password_hash, status, expires_at, exported_at
		   FROM auth_cache WHERE username = ?`,
		username,
	)
	return scanAuthCache(row)
}

// ListAuthCache returns all auth_cache rows ordered by username.
func (s *SQLStore) ListAuthCache(ctx context.Context) ([]model.AuthCacheEntry, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT user_id, username, password_hash, status, expires_at, exported_at
		   FROM auth_cache ORDER BY username ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list auth_cache: %w", err)
	}
	defer rows.Close()

	var list []model.AuthCacheEntry
	for rows.Next() {
		entry, err := scanAuthCache(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate auth_cache: %w", err)
	}
	return list, nil
}

// CreateSession persists a server-side session record.
func (s *SQLStore) CreateSession(ctx context.Context, sess *model.Session) error {
	ua := sess.UserAgent
	if len(ua) > 250 {
		ua = ua[:250]
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO sessions (id, user_id, csrf_token, ip_address, user_agent, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sess.ID,
		sess.UserID,
		sess.CSRFToken,
		sess.IPAddress,
		ua,
		formatTime(sess.CreatedAt),
		formatTime(sess.ExpiresAt),
	)
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

// GetSession retrieves an active, non-expired session at now.
func (s *SQLStore) GetSession(ctx context.Context, id string, now time.Time) (*model.Session, error) {
	var (
		sess             model.Session
		createdAt, expAt string
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, user_id, csrf_token, ip_address, user_agent, created_at, expires_at
		   FROM sessions WHERE id = ? AND expires_at > ?`,
		id,
		formatTime(now),
	).Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.IPAddress, &sess.UserAgent, &createdAt, &expAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("query session: %w", err)
	}
	sess.CreatedAt, _ = parseTime(createdAt)
	sess.ExpiresAt, _ = parseTime(expAt)
	return &sess, nil
}

// DeleteSession invalidates a single session ID.
func (s *SQLStore) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteUserSessions revokes all active sessions owned by userID.
func (s *SQLStore) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// DeleteExpiredSessions purges sessions whose expiration timestamp is <= now.
func (s *SQLStore) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, formatTime(now))
	return err
}

// SaveConfigVersion appends a new monotonic config_versions snapshot and prunes
// older records beyond retention when retention > 0.
func (s *SQLStore) SaveConfigVersion(ctx context.Context, ver *model.ConfigVersion, retention int) (*model.ConfigVersion, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin save config version tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var maxVer sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(version_no) FROM config_versions WHERE scope = ?`, ver.Scope).Scan(&maxVer); err != nil {
		return nil, fmt.Errorf("query max version_no: %w", err)
	}
	nextNo := 1
	if maxVer.Valid {
		nextNo = int(maxVer.Int64) + 1
	}
	ver.VersionNo = nextNo

	appliedInt := 0
	if ver.Applied {
		appliedInt = 1
	}
	summary := ver.DiffSummary
	if len(summary) > 500 {
		summary = summary[:500]
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO config_versions (id, version_no, scope, content_text, diff_summary, created_by, applied, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ver.ID,
		ver.VersionNo,
		ver.Scope,
		ver.ContentText,
		summary,
		ver.CreatedBy,
		appliedInt,
		formatTime(ver.CreatedAt),
	); err != nil {
		return nil, fmt.Errorf("insert config_version: %w", err)
	}

	if retention > 0 {
		// Fetch excess IDs in Go to avoid MySQL 5.7 "You can't specify target
		// table for update in FROM clause" (Error 1093) on DELETE ... IN (SELECT ...).
		rows, err := tx.QueryContext(
			ctx,
			`SELECT id FROM config_versions WHERE scope = ? ORDER BY version_no DESC`,
			ver.Scope,
		)
		if err != nil {
			return nil, fmt.Errorf("query config_versions for retention: %w", err)
		}
		var staleIDs []string
		idx := 0
		for rows.Next() {
			var cid string
			if err := rows.Scan(&cid); err != nil {
				rows.Close()
				return nil, err
			}
			idx++
			if idx > retention {
				staleIDs = append(staleIDs, cid)
			}
		}
		rows.Close()

		for _, cid := range staleIDs {
			if _, err := tx.ExecContext(ctx, `DELETE FROM config_versions WHERE id = ?`, cid); err != nil {
				return nil, fmt.Errorf("prune stale config_version %q: %w", cid, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit save config version tx: %w", err)
	}
	cp := *ver
	cp.DiffSummary = summary
	return &cp, nil
}

// GetConfigVersion fetches a single configuration snapshot by ID.
func (s *SQLStore) GetConfigVersion(ctx context.Context, id string) (*model.ConfigVersion, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, version_no, scope, content_text, diff_summary, created_by, applied, created_at
		   FROM config_versions WHERE id = ?`,
		id,
	)
	return scanConfigVersion(row)
}

// ListConfigVersions returns recent configuration versions ordered by version_no DESC.
func (s *SQLStore) ListConfigVersions(ctx context.Context, limit int) ([]model.ConfigVersion, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, version_no, scope, content_text, diff_summary, created_by, applied, created_at
		   FROM config_versions ORDER BY version_no DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list config_versions: %w", err)
	}
	defer rows.Close()

	var list []model.ConfigVersion
	for rows.Next() {
		v, err := scanConfigVersion(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *v)
	}
	return list, rows.Err()
}

// CreateProfileExport records a generated client profile export artifact.
func (s *SQLStore) CreateProfileExport(ctx context.Context, exp *model.ProfileExport) error {
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO profile_exports (
			id, user_id, format, server_config_version_id,
			artifact_path, artifact_hash, created_by, created_at, downloaded_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		exp.ID,
		exp.UserID,
		string(exp.Format),
		nullableString(exp.ServerConfigVersionID),
		exp.ArtifactPath,
		exp.ArtifactHash,
		exp.CreatedBy,
		formatTime(exp.CreatedAt),
		formatOptTime(exp.DownloadedAt),
	)
	if err != nil {
		return fmt.Errorf("insert profile_export: %w", err)
	}
	return nil
}

// GetProfileExport retrieves a single export record joined with its owner's username.
func (s *SQLStore) GetProfileExport(ctx context.Context, id string) (*model.ProfileExport, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT p.id, p.user_id, COALESCE(u.username, ''), p.format, p.server_config_version_id,
		        p.artifact_path, p.artifact_hash, p.created_by, p.created_at, p.downloaded_at
		   FROM profile_exports p
		   LEFT JOIN users u ON u.id = p.user_id
		  WHERE p.id = ?`,
		id,
	)
	return scanProfileExport(row)
}

// ListProfileExports lists generated client profiles filtered optionally by userID.
func (s *SQLStore) ListProfileExports(ctx context.Context, userID string, limit int) ([]model.ProfileExport, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT p.id, p.user_id, COALESCE(u.username, ''), p.format, p.server_config_version_id,
	                 p.artifact_path, p.artifact_hash, p.created_by, p.created_at, p.downloaded_at
	            FROM profile_exports p
	            LEFT JOIN users u ON u.id = p.user_id`
	var args []any
	if strings.TrimSpace(userID) != "" {
		query += ` WHERE p.user_id = ?`
		args = append(args, userID)
	}
	query += ` ORDER BY p.created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list profile_exports: %w", err)
	}
	defer rows.Close()

	var list []model.ProfileExport
	for rows.Next() {
		item, err := scanProfileExport(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

// MarkProfileExportDownloaded stamps downloaded_at on the export record and
// updates last_profile_download_at on the owning user atomically.
func (s *SQLStore) MarkProfileExportDownloaded(ctx context.Context, id string, at time.Time) (*model.ProfileExport, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin mark profile downloaded tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	item, err := scanProfileExport(tx.QueryRowContext(
		ctx,
		`SELECT p.id, p.user_id, COALESCE(u.username, ''), p.format, p.server_config_version_id,
		        p.artifact_path, p.artifact_hash, p.created_by, p.created_at, p.downloaded_at
		   FROM profile_exports p
		   LEFT JOIN users u ON u.id = p.user_id
		  WHERE p.id = ?`,
		id,
	))
	if err != nil {
		return nil, err
	}

	ts := formatTime(at)
	if _, err := tx.ExecContext(ctx, `UPDATE profile_exports SET downloaded_at = ? WHERE id = ?`, ts, id); err != nil {
		return nil, fmt.Errorf("update profile_exports downloaded_at: %w", err)
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE users SET last_profile_download_at = ?, updated_at = ? WHERE id = ?`,
		ts, ts, item.UserID,
	); err != nil {
		return nil, fmt.Errorf("update user last_profile_download_at: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit mark profile downloaded tx: %w", err)
	}
	dlTime := at.UTC().Truncate(time.Millisecond)
	item.DownloadedAt = &dlTime
	return item, nil
}

// CreateAuditLog appends an immutable audit trail entry.
func (s *SQLStore) CreateAuditLog(ctx context.Context, entry *model.AuditLog) error {
	summary := entry.Summary
	if len(summary) > 500 {
		summary = summary[:500]
	}
	details := entry.DetailsJSON
	if strings.TrimSpace(details) == "" {
		details = "{}"
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO audit_logs (
			id, actor_user_id, actor_username, actor_role, action_type,
			target_type, target_id, summary, details_json, remote_addr, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID,
		nullableString(entry.ActorUserID),
		entry.ActorUsername,
		entry.ActorRole,
		entry.ActionType,
		entry.TargetType,
		nullableString(entry.TargetID),
		summary,
		details,
		entry.RemoteAddr,
		formatTime(entry.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert audit_log: %w", err)
	}
	return nil
}

// ListAuditLogs queries recent audit events ordered newest first.
func (s *SQLStore) ListAuditLogs(ctx context.Context, filter AuditFilter) ([]model.AuditLog, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, actor_user_id, actor_username, actor_role, action_type,
	                 target_type, target_id, summary, details_json, remote_addr, created_at
	            FROM audit_logs`
	var args []any
	if strings.TrimSpace(filter.ActionType) != "" {
		query += ` WHERE action_type = ?`
		args = append(args, strings.TrimSpace(filter.ActionType))
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit_logs: %w", err)
	}
	defer rows.Close()

	var logs []model.AuditLog
	for rows.Next() {
		var (
			item              model.AuditLog
			actorID, targetID sql.NullString
			createdAt         string
		)
		if err := rows.Scan(
			&item.ID,
			&actorID,
			&item.ActorUsername,
			&item.ActorRole,
			&item.ActionType,
			&item.TargetType,
			&targetID,
			&item.Summary,
			&item.DetailsJSON,
			&item.RemoteAddr,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit_log: %w", err)
		}
		item.ActorUserID = ptrFromNullString(actorID)
		item.TargetID = ptrFromNullString(targetID)
		item.CreatedAt, _ = parseTime(createdAt)
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

// CountAuthFailuresSince counts failed Web and VPN authentication events since
// the given timestamp.
func (s *SQLStore) CountAuthFailuresSince(ctx context.Context, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM audit_logs
		  WHERE action_type IN ('auth.login_failed', 'vpn.auth_failed')
		    AND created_at >= ?`,
		formatTime(since),
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count auth failures: %w", err)
	}
	return count, nil
}

func (s *SQLStore) upsertAuthCacheTx(ctx context.Context, tx *sql.Tx, user *model.User, exportedAt time.Time) error {
	var query string
	switch s.dialect {
	case DialectSQLite:
		query = `INSERT INTO auth_cache (user_id, username, password_hash, status, expires_at, exported_at)
		         VALUES (?, ?, ?, ?, ?, ?)
		         ON CONFLICT(user_id) DO UPDATE SET
		           username = excluded.username,
		           password_hash = excluded.password_hash,
		           status = excluded.status,
		           expires_at = excluded.expires_at,
		           exported_at = excluded.exported_at`
	case DialectMySQL:
		// VALUES(col) is the canonical upsert reference syntax across MySQL 5.7+.
		query = `INSERT INTO auth_cache (user_id, username, password_hash, status, expires_at, exported_at)
		         VALUES (?, ?, ?, ?, ?, ?)
		         ON DUPLICATE KEY UPDATE
		           username = VALUES(username),
		           password_hash = VALUES(password_hash),
		           status = VALUES(status),
		           expires_at = VALUES(expires_at),
		           exported_at = VALUES(exported_at)`
	default:
		return fmt.Errorf("unsupported dialect %q", s.dialect)
	}

	if _, err := tx.ExecContext(
		ctx,
		query,
		user.ID,
		user.Username,
		user.PasswordHash,
		string(user.Status),
		formatOptTime(user.ExpiresAt),
		formatTime(exportedAt),
	); err != nil {
		return fmt.Errorf("upsert auth_cache: %w", err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(r rowScanner) (*model.User, error) {
	var (
		u                                               model.User
		roleStr, statusStr, createdAtStr, updatedAtStr  string
		expiresAt, lastWebLogin, lastVPNLogin, lastDown sql.NullString
	)
	err := r.Scan(
		&u.ID,
		&u.Username,
		&u.PasswordHash,
		&roleStr,
		&statusStr,
		&u.DisplayName,
		&u.Note,
		&expiresAt,
		&lastWebLogin,
		&lastVPNLogin,
		&lastDown,
		&createdAtStr,
		&updatedAtStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("scan user: %w", err)
	}
	u.Role = model.Role(roleStr)
	u.Status = model.UserStatus(statusStr)
	u.ExpiresAt = parseOptTime(expiresAt)
	u.LastWebLoginAt = parseOptTime(lastWebLogin)
	u.LastVPNLoginAt = parseOptTime(lastVPNLogin)
	u.LastProfileDownloadAt = parseOptTime(lastDown)
	u.CreatedAt, _ = parseTime(createdAtStr)
	u.UpdatedAt, _ = parseTime(updatedAtStr)
	return &u, nil
}

func scanAuthCache(r rowScanner) (*model.AuthCacheEntry, error) {
	var (
		e                      model.AuthCacheEntry
		statusStr, exportedStr string
		expiresAt              sql.NullString
	)
	err := r.Scan(&e.UserID, &e.Username, &e.PasswordHash, &statusStr, &expiresAt, &exportedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("scan auth_cache: %w", err)
	}
	e.Status = model.UserStatus(statusStr)
	e.ExpiresAt = parseOptTime(expiresAt)
	e.ExportedAt, _ = parseTime(exportedStr)
	return &e, nil
}

func scanConfigVersion(r rowScanner) (*model.ConfigVersion, error) {
	var (
		v          model.ConfigVersion
		appliedInt int
		createdStr string
	)
	err := r.Scan(
		&v.ID,
		&v.VersionNo,
		&v.Scope,
		&v.ContentText,
		&v.DiffSummary,
		&v.CreatedBy,
		&appliedInt,
		&createdStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("scan config_version: %w", err)
	}
	v.Applied = appliedInt != 0
	v.CreatedAt, _ = parseTime(createdStr)
	return &v, nil
}

func scanProfileExport(r rowScanner) (*model.ProfileExport, error) {
	var (
		p                  model.ProfileExport
		formatStr, created string
		verID, downloaded  sql.NullString
	)
	err := r.Scan(
		&p.ID,
		&p.UserID,
		&p.Username,
		&formatStr,
		&verID,
		&p.ArtifactPath,
		&p.ArtifactHash,
		&p.CreatedBy,
		&created,
		&downloaded,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("scan profile_export: %w", err)
	}
	p.Format = model.ProfileFormat(formatStr)
	p.ServerConfigVersionID = ptrFromNullString(verID)
	p.CreatedAt, _ = parseTime(created)
	p.DownloadedAt = parseOptTime(downloaded)
	return &p, nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(isoTimeLayout)
}

func formatOptTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC().Format(isoTimeLayout)
}

func parseTime(raw string) (time.Time, error) {
	if t, err := time.Parse(isoTimeLayout, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	return t.UTC(), err
}

func parseOptTime(ns sql.NullString) *time.Time {
	if !ns.Valid || strings.TrimSpace(ns.String) == "" {
		return nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil
	}
	return &t
}

func nullableString(s *string) any {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil
	}
	return *s
}

func ptrFromNullString(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func isDuplicateErr(err error) bool {
	if err == nil {
		return false
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) && myErr.Number == 1062 {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "Duplicate entry")
}
