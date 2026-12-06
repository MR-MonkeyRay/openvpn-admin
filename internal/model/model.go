// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package model defines the core domain entities, value objects, and sentinel
// errors shared across storage, business services, and transport handlers.
package model

import (
	"errors"
	"time"
)

// Domain sentinel errors returned across repository and service boundaries.
var (
	ErrNotFound     = errors.New("resource not found")
	ErrConflict     = errors.New("resource conflict")
	ErrUnauthorized = errors.New("authentication required")
	ErrForbidden    = errors.New("insufficient permissions")
	ErrValidation   = errors.New("validation failed")
)

// Role identifies the authorization level assigned to an account.
type Role string

// Supported account roles.
const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Valid reports whether r is a recognized account role.
func (r Role) Valid() bool {
	return r == RoleAdmin || r == RoleUser
}

// UserStatus represents the lifecycle state of an account.
type UserStatus string

// Supported user lifecycle states.
const (
	StatusActive   UserStatus = "active"
	StatusDisabled UserStatus = "disabled"
	StatusDeleted  UserStatus = "deleted"
)

// Valid reports whether s is a recognized user status.
func (s UserStatus) Valid() bool {
	return s == StatusActive || s == StatusDisabled || s == StatusDeleted
}

// ProfileFormat identifies the serialization format of an exported VPN profile.
type ProfileFormat string

// Supported client profile export formats.
const (
	FormatInlineOVPN ProfileFormat = "inline_ovpn"
	FormatZip        ProfileFormat = "zip"
)

// Valid reports whether f is a supported client profile export format.
func (f ProfileFormat) Valid() bool {
	return f == FormatInlineOVPN || f == FormatZip
}

// AuthReason describes why an authentication attempt succeeded or was rejected.
type AuthReason string

// Machine-readable authentication outcome codes.
const (
	ReasonOK              AuthReason = "OK"
	ReasonUserNotFound    AuthReason = "USER_NOT_FOUND"
	ReasonUserDisabled    AuthReason = "USER_DISABLED"
	ReasonUserDeleted     AuthReason = "USER_DELETED"
	ReasonUserExpired     AuthReason = "USER_EXPIRED"
	ReasonInvalidPassword AuthReason = "INVALID_PASSWORD"
)

// User represents a unified Web console and OpenVPN client account.
type User struct {
	ID                    string     `json:"id"`
	Username              string     `json:"username"`
	PasswordHash          string     `json:"-"`
	Role                  Role       `json:"role"`
	Status                UserStatus `json:"status"`
	DisplayName           string     `json:"displayName"`
	Note                  string     `json:"note"`
	ExpiresAt             *time.Time `json:"expiresAt"`
	LastWebLoginAt        *time.Time `json:"lastWebLoginAt"`
	LastVPNLoginAt        *time.Time `json:"lastVpnLoginAt"`
	LastProfileDownloadAt *time.Time `json:"lastProfileDownloadAt"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             time.Time  `json:"updatedAt"`
}

// CanAuthenticate evaluates whether u is eligible to authenticate at now.
func (u *User) CanAuthenticate(now time.Time) (bool, AuthReason) {
	if u == nil {
		return false, ReasonUserNotFound
	}
	switch u.Status {
	case StatusDisabled:
		return false, ReasonUserDisabled
	case StatusDeleted:
		return false, ReasonUserDeleted
	case StatusActive:
		// Continue to expiration check.
	default:
		return false, ReasonUserDisabled
	}
	if u.ExpiresAt != nil && !u.ExpiresAt.After(now) {
		return false, ReasonUserExpired
	}
	return true, ReasonOK
}

// AuthCacheEntry stores the minimal credential projection needed by OpenVPN's
// auth-user-pass-verify hook.
type AuthCacheEntry struct {
	UserID       string     `json:"userId"`
	Username     string     `json:"username"`
	PasswordHash string     `json:"-"`
	Status       UserStatus `json:"status"`
	ExpiresAt    *time.Time `json:"expiresAt"`
	ExportedAt   time.Time  `json:"exportedAt"`
}

// CanAuthenticate evaluates whether e permits VPN login at now.
func (e *AuthCacheEntry) CanAuthenticate(now time.Time) (bool, AuthReason) {
	if e == nil {
		return false, ReasonUserNotFound
	}
	switch e.Status {
	case StatusDisabled:
		return false, ReasonUserDisabled
	case StatusDeleted:
		return false, ReasonUserDeleted
	case StatusActive:
	default:
		return false, ReasonUserDisabled
	}
	if e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
		return false, ReasonUserExpired
	}
	return true, ReasonOK
}

// Session represents an authenticated server-side Web session.
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"userId"`
	CSRFToken string    `json:"csrfToken"`
	IPAddress string    `json:"ipAddress"`
	UserAgent string    `json:"userAgent"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ConfigVersion records a saved or applied snapshot of the OpenVPN server
// configuration file for auditing and rollback.
type ConfigVersion struct {
	ID          string    `json:"id"`
	VersionNo   int       `json:"versionNo"`
	Scope       string    `json:"scope"`
	ContentText string    `json:"contentText"`
	DiffSummary string    `json:"diffSummary"`
	CreatedBy   string    `json:"createdBy"`
	Applied     bool      `json:"applied"`
	CreatedAt   time.Time `json:"createdAt"`
}

// AuditLog captures a security-sensitive administrative or authentication event.
type AuditLog struct {
	ID            string    `json:"id"`
	ActorUserID   *string   `json:"actorUserId"`
	ActorUsername string    `json:"actorUsername"`
	ActorRole     string    `json:"actorRole"`
	ActionType    string    `json:"actionType"`
	TargetType    string    `json:"targetType"`
	TargetID      *string   `json:"targetId"`
	Summary       string    `json:"summary"`
	DetailsJSON   string    `json:"detailsJson"`
	RemoteAddr    string    `json:"remoteAddr"`
	CreatedAt     time.Time `json:"createdAt"`
}

// ProfileExport tracks a generated OpenVPN client configuration artifact.
type ProfileExport struct {
	ID                    string        `json:"id"`
	UserID                string        `json:"userId"`
	Username              string        `json:"username"`
	Format                ProfileFormat `json:"format"`
	ServerConfigVersionID *string       `json:"serverConfigVersionId"`
	ArtifactPath          string        `json:"artifactPath"`
	ArtifactHash          string        `json:"artifactHash"`
	CreatedBy             string        `json:"createdBy"`
	CreatedAt             time.Time     `json:"createdAt"`
	DownloadedAt          *time.Time    `json:"downloadedAt"`
}

// VPNSession describes an active OpenVPN client tunnel reported by the status
// file or management socket.
type VPNSession struct {
	Username       string    `json:"username"`
	CommonName     string    `json:"commonName"`
	RemoteAddress  string    `json:"remoteAddress"`
	VirtualAddress string    `json:"virtualAddress"`
	BytesIn        uint64    `json:"bytesIn"`
	BytesOut       uint64    `json:"bytesOut"`
	ConnectedAt    time.Time `json:"connectedAt"`
}
