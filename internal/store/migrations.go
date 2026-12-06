// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package store

// migration represents a versioned, idempotent DDL migration step.
type migration struct {
	version    int
	statements []string
}

var sqliteMigrations = []migration{
	{
		version: 1,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS users (
				id TEXT PRIMARY KEY,
				username TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				role TEXT NOT NULL,
				status TEXT NOT NULL,
				display_name TEXT NOT NULL,
				note TEXT NOT NULL,
				expires_at TEXT,
				last_web_login_at TEXT,
				last_vpn_login_at TEXT,
				last_profile_download_at TEXT,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_users_status_created ON users(status, created_at)`,
			`CREATE TABLE IF NOT EXISTS auth_cache (
				user_id TEXT PRIMARY KEY,
				username TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				status TEXT NOT NULL,
				expires_at TEXT,
				exported_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS sessions (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				csrf_token TEXT NOT NULL,
				ip_address TEXT NOT NULL,
				user_agent TEXT NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
			`CREATE TABLE IF NOT EXISTS config_versions (
				id TEXT PRIMARY KEY,
				version_no INTEGER NOT NULL,
				scope TEXT NOT NULL,
				content_text TEXT NOT NULL,
				diff_summary TEXT NOT NULL,
				created_by TEXT NOT NULL,
				applied INTEGER NOT NULL DEFAULT 0,
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_config_versions_created_at ON config_versions(created_at)`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				id TEXT PRIMARY KEY,
				actor_user_id TEXT,
				actor_username TEXT NOT NULL,
				actor_role TEXT NOT NULL,
				action_type TEXT NOT NULL,
				target_type TEXT NOT NULL,
				target_id TEXT,
				summary TEXT NOT NULL,
				details_json TEXT NOT NULL,
				remote_addr TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created ON audit_logs(action_type, created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at)`,
			`CREATE TABLE IF NOT EXISTS profile_exports (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				format TEXT NOT NULL,
				server_config_version_id TEXT,
				artifact_path TEXT NOT NULL,
				artifact_hash TEXT NOT NULL,
				created_by TEXT NOT NULL,
				created_at TEXT NOT NULL,
				downloaded_at TEXT
			)`,
			`CREATE INDEX IF NOT EXISTS idx_profile_exports_user_created ON profile_exports(user_id, created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_profile_exports_created_at ON profile_exports(created_at)`,
		},
	},
}

// mysqlMigrations strictly conforms to MySQL 5.7 InnoDB rules:
//   - Indexed VARCHAR columns are bounded to <= 128 utf8mb4 chars (<= 512 bytes,
//     safely below the 767-byte legacy InnoDB prefix ceiling).
//   - Secondary indexes are declared inline within CREATE TABLE IF NOT EXISTS
//     because MySQL 5.7 does not support "CREATE INDEX IF NOT EXISTS".
//   - TEXT / MEDIUMTEXT columns carry no DEFAULT clauses (MySQL 5.7 Error 1101).
var mysqlMigrations = []migration{
	{
		version: 1,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS users (
				id VARCHAR(64) NOT NULL PRIMARY KEY,
				username VARCHAR(128) NOT NULL,
				password_hash VARCHAR(255) NOT NULL,
				role VARCHAR(32) NOT NULL,
				status VARCHAR(32) NOT NULL,
				display_name VARCHAR(128) NOT NULL,
				note TEXT NOT NULL,
				expires_at VARCHAR(32) NULL,
				last_web_login_at VARCHAR(32) NULL,
				last_vpn_login_at VARCHAR(32) NULL,
				last_profile_download_at VARCHAR(32) NULL,
				created_at VARCHAR(32) NOT NULL,
				updated_at VARCHAR(32) NOT NULL,
				UNIQUE KEY uk_users_username (username),
				KEY idx_users_status_created (status, created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
			`CREATE TABLE IF NOT EXISTS auth_cache (
				user_id VARCHAR(64) NOT NULL PRIMARY KEY,
				username VARCHAR(128) NOT NULL,
				password_hash VARCHAR(255) NOT NULL,
				status VARCHAR(32) NOT NULL,
				expires_at VARCHAR(32) NULL,
				exported_at VARCHAR(32) NOT NULL,
				UNIQUE KEY uk_auth_cache_username (username)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
			`CREATE TABLE IF NOT EXISTS sessions (
				id VARCHAR(64) NOT NULL PRIMARY KEY,
				user_id VARCHAR(64) NOT NULL,
				csrf_token VARCHAR(64) NOT NULL,
				ip_address VARCHAR(64) NOT NULL,
				user_agent VARCHAR(255) NOT NULL,
				created_at VARCHAR(32) NOT NULL,
				expires_at VARCHAR(32) NOT NULL,
				KEY idx_sessions_user_id (user_id),
				KEY idx_sessions_expires_at (expires_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
			`CREATE TABLE IF NOT EXISTS config_versions (
				id VARCHAR(64) NOT NULL PRIMARY KEY,
				version_no INT NOT NULL,
				scope VARCHAR(32) NOT NULL,
				content_text MEDIUMTEXT NOT NULL,
				diff_summary VARCHAR(512) NOT NULL,
				created_by VARCHAR(128) NOT NULL,
				applied TINYINT(1) NOT NULL DEFAULT 0,
				created_at VARCHAR(32) NOT NULL,
				KEY idx_config_versions_created_at (created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				id VARCHAR(64) NOT NULL PRIMARY KEY,
				actor_user_id VARCHAR(64) NULL,
				actor_username VARCHAR(128) NOT NULL,
				actor_role VARCHAR(32) NOT NULL,
				action_type VARCHAR(64) NOT NULL,
				target_type VARCHAR(64) NOT NULL,
				target_id VARCHAR(128) NULL,
				summary VARCHAR(512) NOT NULL,
				details_json TEXT NOT NULL,
				remote_addr VARCHAR(64) NOT NULL,
				created_at VARCHAR(32) NOT NULL,
				KEY idx_audit_logs_action_created (action_type, created_at),
				KEY idx_audit_logs_created_at (created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
			`CREATE TABLE IF NOT EXISTS profile_exports (
				id VARCHAR(64) NOT NULL PRIMARY KEY,
				user_id VARCHAR(64) NOT NULL,
				format VARCHAR(32) NOT NULL,
				server_config_version_id VARCHAR(64) NULL,
				artifact_path VARCHAR(512) NOT NULL,
				artifact_hash VARCHAR(64) NOT NULL,
				created_by VARCHAR(128) NOT NULL,
				created_at VARCHAR(32) NOT NULL,
				downloaded_at VARCHAR(32) NULL,
				KEY idx_profile_exports_user_created (user_id, created_at),
				KEY idx_profile_exports_created_at (created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC`,
		},
	},
}
