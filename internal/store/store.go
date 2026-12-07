// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package store defines the persistence abstraction and provides dual-dialect
// SQL implementations compatible with SQLite and MySQL 5.7+.
package store

import (
	"context"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

// Dialect identifies the target relational SQL engine.
type Dialect string

// Supported SQL dialects.
const (
	DialectSQLite Dialect = "sqlite"
	DialectMySQL  Dialect = "mysql"
)

// UserPatch specifies mutable account fields during an administrative update.
type UserPatch struct {
	DisplayName  *string
	Role         *model.Role
	Status       *model.UserStatus
	Note         *string
	ExpiresAt    *time.Time
	ClearExpires bool
	PasswordHash *string
}

// AuditFilter constrains audit log queries.
type AuditFilter struct {
	ActionType string
	Limit      int
}

// Store defines the persistence contract shared across SQLite and MySQL 5.7+.
type Store interface {
	// Dialect returns the underlying SQL dialect ("sqlite" or "mysql").
	Dialect() Dialect
	// Ping checks database liveness within ctx.
	Ping(ctx context.Context) error
	// Migrate applies idempotent schema migrations.
	Migrate(ctx context.Context) error
	// Close releases all pooled database connections.
	Close() error

	// User operations.
	CreateUser(ctx context.Context, user *model.User) error
	GetUserByID(ctx context.Context, id string) (*model.User, error)
	GetUserByUsername(ctx context.Context, username string) (*model.User, error)
	ListUsers(ctx context.Context, includeDeleted bool) ([]model.User, error)
	UpdateUser(ctx context.Context, id string, patch UserPatch, updatedAt time.Time) (*model.User, error)
	RecordWebLogin(ctx context.Context, id string, at time.Time) error
	RecordVPNLogin(ctx context.Context, id string, at time.Time) error

	// Auth cache operations in primary database.
	GetAuthCacheByUsername(ctx context.Context, username string) (*model.AuthCacheEntry, error)
	ListAuthCache(ctx context.Context) ([]model.AuthCacheEntry, error)

	// Session operations.
	CreateSession(ctx context.Context, sess *model.Session) error
	GetSession(ctx context.Context, id string, now time.Time) (*model.Session, error)
	DeleteSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) error

	// OpenVPN configuration version operations.
	SaveConfigVersion(ctx context.Context, ver *model.ConfigVersion, retention int) (*model.ConfigVersion, error)
	GetConfigVersion(ctx context.Context, id string) (*model.ConfigVersion, error)
	ListConfigVersions(ctx context.Context, limit int) ([]model.ConfigVersion, error)

	// Client profile export operations.
	CreateProfileExport(ctx context.Context, exp *model.ProfileExport) error
	GetProfileExport(ctx context.Context, id string) (*model.ProfileExport, error)
	ListProfileExports(ctx context.Context, userID string, limit int) ([]model.ProfileExport, error)
	MarkProfileExportDownloaded(ctx context.Context, id string, at time.Time) (*model.ProfileExport, error)

	// Audit log operations.
	CreateAuditLog(ctx context.Context, entry *model.AuditLog) error
	ListAuditLogs(ctx context.Context, filter AuditFilter) ([]model.AuditLog, error)
	CountAuthFailuresSince(ctx context.Context, since time.Time) (int, error)
}
