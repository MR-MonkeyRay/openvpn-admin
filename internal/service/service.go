// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package service implements the core application workflows for user
// administration, session authentication, OpenVPN server configuration
// lifecycle, client profile generation, and audit logging.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/openvpn"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{1,63}$`)

// Actor describes the authenticated (or system) principal performing an action.
type Actor struct {
	UserID     string
	Username   string
	Role       string
	RemoteAddr string
}

// CreateUserInput carries validated user creation parameters.
type CreateUserInput struct {
	Username    string
	Password    string
	Role        model.Role
	Status      model.UserStatus
	DisplayName string
	Note        string
	ExpiresAt   *time.Time
}

// UpdateUserInput carries partial user modification parameters.
type UpdateUserInput struct {
	DisplayName  *string
	Role         *model.Role
	Status       *model.UserStatus
	Note         *string
	ExpiresAt    *time.Time
	ClearExpires bool
	NewPassword  string
}

// ConfigPreview holds the before/after text and line-level LCS diff of a
// candidate OpenVPN server configuration.
type ConfigPreview struct {
	BeforeText string `json:"beforeText"`
	AfterText  string `json:"afterText"`
	Diff       string `json:"diff"`
}

// GeneratedProfile describes a newly exported client VPN configuration file.
type GeneratedProfile struct {
	Export  model.ProfileExport `json:"export"`
	Content []byte              `json:"-"`
	Text    string              `json:"content,omitempty"`
}

// Alert represents an operational warning surfaced on the admin dashboard.
type Alert struct {
	Title   string `json:"title"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// DashboardData aggregates operational KPIs and recent activity for admins.
type DashboardData struct {
	OnlineCount        int                   `json:"onlineCount"`
	EnabledUsers       int                   `json:"enabledUsers"`
	FailedAuthCount24h int                   `json:"failedAuthCount"`
	RollbackReadyCount int                   `json:"rollbackReadyCount"`
	DatabaseDriver     string                `json:"databaseDriver"`
	ServiceName        string                `json:"serviceName"`
	ServiceState       string                `json:"serviceState"`
	ConfigForm         openvpn.ConfigForm    `json:"configSummary"`
	LastAppliedAt      *time.Time            `json:"lastAppliedAt"`
	OnlineSessions     []model.VPNSession    `json:"sessions"`
	RecentAuditLogs    []model.AuditLog      `json:"auditLogs"`
	RecentExports      []model.ProfileExport `json:"exportsList"`
	Alerts             []Alert               `json:"alerts"`
}

// Service coordinates persistence, auth-cache synchronization, and OpenVPN
// configuration management.
type Service struct {
	cfg   config.Config
	store store.Store
	cache *authcache.SnapshotWriter
	now   func() time.Time
}

// New constructs a Service backed by st and optional SQLite auth-cache writer.
func New(cfg config.Config, st store.Store, cache *authcache.SnapshotWriter) *Service {
	return &Service{
		cfg:   cfg,
		store: st,
		cache: cache,
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// Store returns the underlying persistence store.
func (svc *Service) Store() store.Store {
	return svc.store
}

// Bootstrap runs schema migrations, initializes server.conf and export
// directories, provisions the initial administrator if missing, and reconciles
// the read-only SQLite auth-cache.db snapshot.
func (svc *Service) Bootstrap(ctx context.Context) error {
	if err := svc.store.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate store: %w", err)
	}
	if err := os.MkdirAll(svc.cfg.OpenVPN.ExportDir, 0o750); err != nil {
		return fmt.Errorf("create export dir: %w", err)
	}
	if _, err := svc.ReadRawServerConfig(); err != nil {
		return fmt.Errorf("bootstrap server.conf: %w", err)
	}

	adminUser := strings.TrimSpace(svc.cfg.Security.BootstrapAdminUsername)
	adminPass := svc.cfg.Security.BootstrapAdminPassword
	if adminUser != "" && adminPass != "" {
		if _, err := svc.store.GetUserByUsername(ctx, adminUser); errors.Is(err, model.ErrNotFound) {
			if _, err := svc.CreateUser(ctx, CreateUserInput{
				Username:    adminUser,
				Password:    adminPass,
				Role:        model.RoleAdmin,
				Status:      model.StatusActive,
				DisplayName: "Administrator",
				Note:        "Bootstrap administrator",
			}, Actor{Username: "system", Role: "system"}); err != nil && !errors.Is(err, model.ErrConflict) {
				return fmt.Errorf("bootstrap admin %q: %w", adminUser, err)
			}
		}
	}

	if svc.cache != nil {
		entries, err := svc.store.ListAuthCache(ctx)
		if err != nil {
			return fmt.Errorf("list auth_cache for reconciliation: %w", err)
		}
		if err := svc.cache.Reconcile(ctx, entries); err != nil {
			return fmt.Errorf("reconcile auth-cache.db: %w", err)
		}
	}
	return nil
}

// LoginWeb authenticates a Web console login attempt, creates a persistent
// session, and logs the authentication outcome.
func (svc *Service) LoginWeb(ctx context.Context, username, password, ipAddr, userAgent string) (*model.User, *model.Session, model.AuthReason, error) {
	now := svc.now()
	cleanUser := strings.TrimSpace(username)

	user, err := svc.store.GetUserByUsername(ctx, cleanUser)
	if err != nil {
		if errors.Is(err, model.ErrNotFound) {
			_ = svc.recordAudit(ctx, Actor{Username: cleanUser, Role: "anonymous", RemoteAddr: ipAddr},
				"auth.login_failed", "user", "", fmt.Sprintf("Failed login for unknown user %q", cleanUser),
				map[string]any{"reason": model.ReasonUserNotFound})
			return nil, nil, model.ReasonUserNotFound, nil
		}
		return nil, nil, "", err
	}

	if ok, reason := user.CanAuthenticate(now); !ok {
		_ = svc.recordAudit(ctx, Actor{UserID: user.ID, Username: user.Username, Role: string(user.Role), RemoteAddr: ipAddr},
			"auth.login_failed", "user", user.ID, fmt.Sprintf("Rejected login for %s (%s)", user.Username, reason),
			map[string]any{"reason": reason})
		return nil, nil, reason, nil
	}

	if !crypto.VerifyPassword(password, user.PasswordHash) {
		_ = svc.recordAudit(ctx, Actor{UserID: user.ID, Username: user.Username, Role: string(user.Role), RemoteAddr: ipAddr},
			"auth.login_failed", "user", user.ID, fmt.Sprintf("Invalid password for %s", user.Username),
			map[string]any{"reason": model.ReasonInvalidPassword})
		return nil, nil, model.ReasonInvalidPassword, nil
	}

	if err := svc.store.RecordWebLogin(ctx, user.ID, now); err != nil {
		return nil, nil, "", err
	}
	_ = svc.store.DeleteExpiredSessions(ctx, now)

	sessID, err := crypto.RandomHex(24)
	if err != nil {
		return nil, nil, "", err
	}
	csrfTok, err := crypto.RandomHex(24)
	if err != nil {
		return nil, nil, "", err
	}

	sess := &model.Session{
		ID:        sessID,
		UserID:    user.ID,
		CSRFToken: csrfTok,
		IPAddress: ipAddr,
		UserAgent: userAgent,
		CreatedAt: now,
		ExpiresAt: now.Add(svc.cfg.Security.SessionTTL),
	}
	if err := svc.store.CreateSession(ctx, sess); err != nil {
		return nil, nil, "", err
	}

	refreshed, err := svc.store.GetUserByID(ctx, user.ID)
	if err != nil {
		return nil, nil, "", err
	}

	_ = svc.recordAudit(ctx, Actor{UserID: refreshed.ID, Username: refreshed.Username, Role: string(refreshed.Role), RemoteAddr: ipAddr},
		"auth.login", "user", refreshed.ID, fmt.Sprintf("%s signed in to Web console", refreshed.Username), nil)

	return refreshed, sess, model.ReasonOK, nil
}

// LogoutWeb invalidates a session by ID.
func (svc *Service) LogoutWeb(ctx context.Context, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	return svc.store.DeleteSession(ctx, sessionID)
}

// CreateUser validates input, hashes the password with Argon2id, persists the
// account, syncs auth-cache.db, and logs an audit entry.
func (svc *Service) CreateUser(ctx context.Context, in CreateUserInput, actor Actor) (*model.User, error) {
	username := strings.TrimSpace(in.Username)
	if !usernamePattern.MatchString(username) {
		return nil, fmt.Errorf("%w: username must match %s", model.ErrValidation, usernamePattern.String())
	}
	if len(in.Password) < 6 {
		return nil, fmt.Errorf("%w: password must be at least 6 characters", model.ErrValidation)
	}
	role := in.Role
	if role == "" {
		role = model.RoleUser
	}
	if !role.Valid() {
		return nil, fmt.Errorf("%w: invalid role %q", model.ErrValidation, role)
	}
	status := in.Status
	if status == "" {
		status = model.StatusActive
	}
	if !status.Valid() || status == model.StatusDeleted {
		return nil, fmt.Errorf("%w: invalid initial status %q", model.ErrValidation, status)
	}

	hash, err := crypto.HashPassword(in.Password)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrValidation, err)
	}

	now := svc.now()
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = username
	}
	user := &model.User{
		ID:           "usr_" + uuid.NewString(),
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		Status:       status,
		DisplayName:  displayName,
		Note:         strings.TrimSpace(in.Note),
		ExpiresAt:    in.ExpiresAt,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := svc.store.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	if svc.cache != nil {
		if err := svc.cache.SyncUser(ctx, user, now); err != nil {
			return nil, err
		}
	}

	_ = svc.recordAudit(ctx, actor, "user.create", "user", user.ID,
		fmt.Sprintf("Created user %s (role=%s)", user.Username, user.Role),
		map[string]any{"username": user.Username, "role": user.Role})
	return user, nil
}

// UpdateUser applies administrative edits (and optional password rotation) to
// an existing account, syncing auth-cache.db and revoking sessions if needed.
func (svc *Service) UpdateUser(ctx context.Context, userID string, in UpdateUserInput, actor Actor) (*model.User, error) {
	var patch store.UserPatch
	if in.DisplayName != nil {
		v := strings.TrimSpace(*in.DisplayName)
		patch.DisplayName = &v
	}
	if in.Role != nil {
		if !in.Role.Valid() {
			return nil, fmt.Errorf("%w: invalid role %q", model.ErrValidation, *in.Role)
		}
		patch.Role = in.Role
	}
	if in.Status != nil {
		if !in.Status.Valid() {
			return nil, fmt.Errorf("%w: invalid status %q", model.ErrValidation, *in.Status)
		}
		patch.Status = in.Status
	}
	if in.Note != nil {
		v := strings.TrimSpace(*in.Note)
		patch.Note = &v
	}
	patch.ExpiresAt = in.ExpiresAt
	patch.ClearExpires = in.ClearExpires

	revokeSessions := false
	if strings.TrimSpace(in.NewPassword) != "" {
		if len(in.NewPassword) < 6 {
			return nil, fmt.Errorf("%w: password must be at least 6 characters", model.ErrValidation)
		}
		hash, err := crypto.HashPassword(in.NewPassword)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", model.ErrValidation, err)
		}
		patch.PasswordHash = &hash
		revokeSessions = true
	}
	if patch.Status != nil && *patch.Status != model.StatusActive {
		revokeSessions = true
	}

	now := svc.now()
	updated, err := svc.store.UpdateUser(ctx, userID, patch, now)
	if err != nil {
		return nil, err
	}
	if svc.cache != nil {
		if err := svc.cache.SyncUser(ctx, updated, now); err != nil {
			return nil, err
		}
	}
	if revokeSessions {
		_ = svc.store.DeleteUserSessions(ctx, userID)
	}

	_ = svc.recordAudit(ctx, actor, "user.update", "user", updated.ID,
		fmt.Sprintf("Updated user %s (status=%s, role=%s)", updated.Username, updated.Status, updated.Role),
		map[string]any{"status": updated.Status, "role": updated.Role, "passwordRotated": patch.PasswordHash != nil})
	return updated, nil
}

// ResetPassword rotates a user's password and invalidates their active sessions.
func (svc *Service) ResetPassword(ctx context.Context, userID, newPassword string, actor Actor) (*model.User, error) {
	if len(newPassword) < 6 {
		return nil, fmt.Errorf("%w: password must be at least 6 characters", model.ErrValidation)
	}
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrValidation, err)
	}
	now := svc.now()
	updated, err := svc.store.UpdateUser(ctx, userID, store.UserPatch{PasswordHash: &hash}, now)
	if err != nil {
		return nil, err
	}
	if svc.cache != nil {
		if err := svc.cache.SyncUser(ctx, updated, now); err != nil {
			return nil, err
		}
	}
	_ = svc.store.DeleteUserSessions(ctx, userID)

	_ = svc.recordAudit(ctx, actor, "user.reset_password", "user", updated.ID,
		fmt.Sprintf("Reset password for %s", updated.Username), nil)
	return updated, nil
}

// SetUserStatus transitions a user to active, disabled, or deleted.
func (svc *Service) SetUserStatus(ctx context.Context, userID string, status model.UserStatus, actor Actor) (*model.User, error) {
	if !status.Valid() {
		return nil, fmt.Errorf("%w: invalid status %q", model.ErrValidation, status)
	}
	now := svc.now()
	updated, err := svc.store.UpdateUser(ctx, userID, store.UserPatch{Status: &status}, now)
	if err != nil {
		return nil, err
	}
	if svc.cache != nil {
		if err := svc.cache.SyncUser(ctx, updated, now); err != nil {
			return nil, err
		}
	}
	if status != model.StatusActive {
		_ = svc.store.DeleteUserSessions(ctx, userID)
	}

	action := "user." + string(status)
	_ = svc.recordAudit(ctx, actor, action, "user", updated.ID,
		fmt.Sprintf("Set user %s status to %s", updated.Username, status), nil)
	return updated, nil
}

// ReadRawServerConfig reads server.conf, creating a baseline configuration on
// first run when the file does not yet exist.
func (svc *Service) ReadRawServerConfig() (string, error) {
	confPath := svc.cfg.OpenVPN.ServerConfPath
	if _, err := os.Stat(confPath); errors.Is(err, os.ErrNotExist) {
		def := openvpn.DefaultServerConfig()
		def.Port = fmt.Sprintf("%d", svc.cfg.OpenVPN.Port)
		def.Proto = svc.cfg.OpenVPN.Proto
		def.ServerNetwork = svc.cfg.OpenVPN.ServerNetwork
		def.AuthUserPassVerify = svc.cfg.OpenVPN.AuthScriptPath + " via-file"
		def.ManagementSocket = svc.cfg.OpenVPN.ManagementSocket
		def.StatusPath = svc.cfg.OpenVPN.StatusPath
		def.LogPath = svc.cfg.OpenVPN.LogPath
		initial := openvpn.BuildServerConfig(def) + "\n"
		if err := writeAtomicFile(confPath, []byte(initial), 0o640); err != nil {
			return "", err
		}
		return initial, nil
	}

	raw, err := os.ReadFile(confPath)
	if err != nil {
		return "", fmt.Errorf("read server.conf: %w", err)
	}
	return string(raw), nil
}

// ReadConfigForm returns the structured form view of server.conf along with
// the current version label.
func (svc *Service) ReadConfigForm(ctx context.Context) (openvpn.ConfigForm, error) {
	raw, err := svc.ReadRawServerConfig()
	if err != nil {
		return openvpn.ConfigForm{}, err
	}
	parsed := openvpn.ParseServerConfig(raw)
	verLabel := "bootstrap"
	if versions, err := svc.store.ListConfigVersions(ctx, 1); err == nil && len(versions) > 0 {
		verLabel = fmt.Sprintf("v%d", versions[0].VersionNo)
	}
	return parsed.ToForm(verLabel), nil
}

// PreviewConfig validates form and computes a line-level LCS diff against the
// active server.conf without writing the candidate changes to disk.
func (svc *Service) PreviewConfig(form openvpn.ConfigForm) (ConfigPreview, error) {
	if err := openvpn.ValidateForm(form); err != nil {
		return ConfigPreview{}, err
	}
	before, err := svc.ReadRawServerConfig()
	if err != nil {
		return ConfigPreview{}, err
	}
	base := openvpn.ParseServerConfig(before)
	after := openvpn.BuildServerConfig(openvpn.FormToServerConfig(form, base))
	return ConfigPreview{
		BeforeText: before,
		AfterText:  after,
		Diff:       openvpn.DiffText(before, after),
	}, nil
}

// SaveConfig validates and persists server.conf, recording either a draft
// (apply=false) or an applied version (apply=true) in config_versions.
func (svc *Service) SaveConfig(ctx context.Context, form openvpn.ConfigForm, apply bool, actor Actor) (ConfigPreview, *model.ConfigVersion, error) {
	preview, err := svc.PreviewConfig(form)
	if err != nil {
		return ConfigPreview{}, nil, err
	}
	if err := writeAtomicFile(svc.cfg.OpenVPN.ServerConfPath, []byte(preview.AfterText+"\n"), 0o640); err != nil {
		return ConfigPreview{}, nil, err
	}

	ver, err := svc.store.SaveConfigVersion(ctx, &model.ConfigVersion{
		ID:          "cfg_" + uuid.NewString(),
		Scope:       "server",
		ContentText: preview.AfterText,
		DiffSummary: openvpn.SummarizeDiff(preview.Diff),
		CreatedBy:   defaultActorName(actor),
		Applied:     apply,
		CreatedAt:   svc.now(),
	}, svc.cfg.OpenVPN.BackupRetentionCount)
	if err != nil {
		return ConfigPreview{}, nil, err
	}

	action := "config.save"
	summary := fmt.Sprintf("Saved OpenVPN server.conf draft (v%d)", ver.VersionNo)
	if apply {
		action = "config.apply"
		summary = fmt.Sprintf("Applied OpenVPN server.conf (v%d)", ver.VersionNo)
	}
	_ = svc.recordAudit(ctx, actor, action, "openvpn-config", ver.ID, summary,
		map[string]any{"versionNo": ver.VersionNo, "diffSummary": ver.DiffSummary})

	return preview, ver, nil
}

// RollbackConfig restores server.conf to an earlier ConfigVersion ID.
func (svc *Service) RollbackConfig(ctx context.Context, versionID string, actor Actor) (*model.ConfigVersion, error) {
	ver, err := svc.store.GetConfigVersion(ctx, versionID)
	if err != nil {
		return nil, err
	}
	if err := writeAtomicFile(svc.cfg.OpenVPN.ServerConfPath, []byte(strings.TrimRight(ver.ContentText, "\n")+"\n"), 0o640); err != nil {
		return nil, err
	}
	_ = svc.recordAudit(ctx, actor, "config.rollback", "openvpn-config", ver.ID,
		fmt.Sprintf("Rolled back OpenVPN server.conf to v%d", ver.VersionNo),
		map[string]any{"versionId": ver.ID, "versionNo": ver.VersionNo})
	return ver, nil
}

// GenerateProfile builds an inline .ovpn or .zip client bundle for userID,
// writes the artifact to ExportDir, and records a ProfileExport row.
func (svc *Service) GenerateProfile(ctx context.Context, userID, remoteOverride string, format model.ProfileFormat, actor Actor) (*GeneratedProfile, error) {
	if format == "" {
		format = model.FormatInlineOVPN
	}
	if !format.Valid() {
		return nil, fmt.Errorf("%w: unsupported profile format %q", model.ErrValidation, format)
	}

	user, err := svc.store.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	rawConf, err := svc.ReadRawServerConfig()
	if err != nil {
		return nil, err
	}
	parsed := openvpn.ParseServerConfig(rawConf)
	serverDir := filepath.Dir(svc.cfg.OpenVPN.ServerConfPath)

	caBytes, err := os.ReadFile(resolveAssetPath(serverDir, parsed.CAPath, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read required CA certificate: %w", err)
	}

	tlsKeyPEM := ""
	switch parsed.TLSMode {
	case "tls-crypt":
		keyBytes, err := os.ReadFile(resolveAssetPath(serverDir, parsed.TLSCryptPath, "tls-crypt.key"))
		if err != nil {
			return nil, fmt.Errorf("read required tls-crypt.key: %w", err)
		}
		tlsKeyPEM = string(keyBytes)
	case "tls-auth":
		keyBytes, err := os.ReadFile(resolveAssetPath(serverDir, parsed.TLSAuthPath, "tls-auth.key"))
		if err != nil {
			return nil, fmt.Errorf("read required tls-auth.key: %w", err)
		}
		tlsKeyPEM = string(keyBytes)
	}

	remote := strings.TrimSpace(remoteOverride)
	if remote == "" {
		remote = svc.cfg.OpenVPN.DefaultRemoteHost(svc.cfg.Server.BaseURL)
	}

	params := openvpn.ClientProfileParams{
		Username:   user.Username,
		RemoteHost: remote,
		Server:     parsed,
		CACertPEM:  string(caBytes),
		TLSKeyPEM:  tlsKeyPEM,
	}

	var (
		artifactBytes []byte
		profileText   string
		ext           string
	)
	if format == model.FormatZip {
		artifactBytes, err = openvpn.BuildClientZip(params)
		if err != nil {
			return nil, err
		}
		ext = "zip"
	} else {
		profileText = openvpn.BuildClientOVPN(params)
		artifactBytes = []byte(profileText)
		ext = "ovpn"
	}

	now := svc.now()
	fileName := fmt.Sprintf("%s-%d.%s", user.Username, now.UnixMilli(), ext)
	artifactPath := filepath.Join(svc.cfg.OpenVPN.ExportDir, fileName)
	if err := writeAtomicFile(artifactPath, artifactBytes, 0o600); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(artifactBytes)
	hashHex := hex.EncodeToString(sum[:])

	var latestVerID *string
	if versions, err := svc.store.ListConfigVersions(ctx, 1); err == nil && len(versions) > 0 {
		id := versions[0].ID
		latestVerID = &id
	}

	exp := &model.ProfileExport{
		ID:                    "exp_" + uuid.NewString(),
		UserID:                user.ID,
		Username:              user.Username,
		Format:                format,
		ServerConfigVersionID: latestVerID,
		ArtifactPath:          artifactPath,
		ArtifactHash:          hashHex,
		CreatedBy:             defaultActorName(actor),
		CreatedAt:             now,
	}
	if err := svc.store.CreateProfileExport(ctx, exp); err != nil {
		return nil, err
	}

	_ = svc.recordAudit(ctx, actor, "profile.generate", "profile", exp.ID,
		fmt.Sprintf("Generated %s client profile for %s", format, user.Username),
		map[string]any{"userId": user.ID, "format": format, "remote": remote})

	return &GeneratedProfile{
		Export:  *exp,
		Content: artifactBytes,
		Text:    profileText,
	}, nil
}

// DownloadProfile loads the exported file bytes and stamps downloaded_at.
func (svc *Service) DownloadProfile(ctx context.Context, exportID string, actor Actor) (*model.ProfileExport, []byte, error) {
	exp, err := svc.store.GetProfileExport(ctx, exportID)
	if err != nil {
		return nil, nil, err
	}
	content, err := os.ReadFile(exp.ArtifactPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read profile artifact: %w", model.ErrNotFound)
	}
	marked, err := svc.store.MarkProfileExportDownloaded(ctx, exportID, svc.now())
	if err != nil {
		return nil, nil, err
	}
	_ = svc.recordAudit(ctx, actor, "profile.download", "profile", marked.ID,
		fmt.Sprintf("Downloaded client profile for %s", marked.Username), nil)
	return marked, content, nil
}

// DisconnectSession attempts to terminate an active client tunnel via the
// OpenVPN management socket and logs an audit entry.
func (svc *Service) DisconnectSession(ctx context.Context, username string, actor Actor) (bool, error) {
	delivered, err := openvpn.DisconnectClient(ctx, svc.cfg.OpenVPN.ManagementSocket, username)
	if err != nil {
		return false, err
	}
	_ = svc.recordAudit(ctx, actor, "session.disconnect", "session", username,
		fmt.Sprintf("Requested VPN disconnect for %s (socket_delivered=%v)", username, delivered),
		map[string]any{"username": username, "delivered": delivered})
	return delivered, nil
}

// BuildDashboard compiles real-time metrics, active VPN sessions, recent
// audit entries, and operational risk alerts for the dashboard view.
func (svc *Service) BuildDashboard(ctx context.Context) (DashboardData, error) {
	now := svc.now()
	users, err := svc.store.ListUsers(ctx, false)
	if err != nil {
		return DashboardData{}, err
	}
	enabledCount := 0
	for _, u := range users {
		if u.Status == model.StatusActive {
			enabledCount++
		}
	}

	versions, err := svc.store.ListConfigVersions(ctx, 20)
	if err != nil {
		return DashboardData{}, err
	}
	var lastApplied *time.Time
	for _, v := range versions {
		if v.Applied {
			t := v.CreatedAt
			lastApplied = &t
			break
		}
	}

	failed24h, err := svc.store.CountAuthFailuresSince(ctx, now.Add(-24*time.Hour))
	if err != nil {
		return DashboardData{}, err
	}
	auditLogs, err := svc.store.ListAuditLogs(ctx, store.AuditFilter{Limit: 10})
	if err != nil {
		return DashboardData{}, err
	}
	exports, err := svc.store.ListProfileExports(ctx, "", 10)
	if err != nil {
		return DashboardData{}, err
	}
	form, err := svc.ReadConfigForm(ctx)
	if err != nil {
		return DashboardData{}, err
	}

	sessions, state := openvpn.QuerySessions(ctx, svc.cfg.OpenVPN.ManagementSocket, svc.cfg.OpenVPN.StatusPath)

	var alerts []Alert
	if failed24h >= 5 {
		alerts = append(alerts, Alert{
			Title:   "近 24 小时认证失败偏高",
			Level:   "warning",
			Message: fmt.Sprintf("过去 24 小时共检测到 %d 次登录或 VPN 认证失败，请前往审计页面排查异常来源。", failed24h),
		})
	}
	if !svc.cfg.Server.SecureCookies() {
		alerts = append(alerts, Alert{
			Title:   "当前为基础 HTTP 访问模式",
			Level:   "warning",
			Message: "生产环境建议在反向代理侧启用 HTTPS 并将 APP_BASE_URL 配置为 https:// 地址。",
		})
	}

	return DashboardData{
		OnlineCount:        len(sessions),
		EnabledUsers:       enabledCount,
		FailedAuthCount24h: failed24h,
		RollbackReadyCount: len(versions),
		DatabaseDriver:     string(svc.store.Dialect()),
		ServiceName:        fmt.Sprintf("openvpn-server@%s.service", svc.cfg.OpenVPN.InstanceName),
		ServiceState:       state,
		ConfigForm:         form,
		LastAppliedAt:      lastApplied,
		OnlineSessions:     sessions,
		RecentAuditLogs:    auditLogs,
		RecentExports:      exports,
		Alerts:             alerts,
	}, nil
}

func (svc *Service) recordAudit(ctx context.Context, actor Actor, actionType, targetType, targetID, summary string, details map[string]any) error {
	detailsJSON := "{}"
	if len(details) > 0 {
		if raw, err := json.Marshal(details); err == nil {
			detailsJSON = string(raw)
		}
	}
	var actorIDPtr *string
	if strings.TrimSpace(actor.UserID) != "" {
		id := actor.UserID
		actorIDPtr = &id
	}
	var targetIDPtr *string
	if strings.TrimSpace(targetID) != "" {
		tid := targetID
		targetIDPtr = &tid
	}
	role := actor.Role
	if role == "" {
		role = "system"
	}
	remote := actor.RemoteAddr
	if remote == "" {
		remote = "local"
	}
	return svc.store.CreateAuditLog(ctx, &model.AuditLog{
		ID:            "aud_" + uuid.NewString(),
		ActorUserID:   actorIDPtr,
		ActorUsername: defaultActorName(actor),
		ActorRole:     role,
		ActionType:    actionType,
		TargetType:    targetType,
		TargetID:      targetIDPtr,
		Summary:       summary,
		DetailsJSON:   detailsJSON,
		RemoteAddr:    remote,
		CreatedAt:     svc.now(),
	})
}

func defaultActorName(a Actor) string {
	if strings.TrimSpace(a.Username) != "" {
		return strings.TrimSpace(a.Username)
	}
	return "system"
}

func resolveAssetPath(serverDir, configuredPath, fallbackName string) string {
	localCandidate := filepath.Join(serverDir, fallbackName)
	if _, err := os.Stat(localCandidate); err == nil {
		return localCandidate
	}
	if strings.TrimSpace(configuredPath) != "" {
		if _, err := os.Stat(configuredPath); err == nil {
			return configuredPath
		}
	}
	return localCandidate
}

func writeAtomicFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create parent dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".ovpn-admin-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", dest, err)
	}
	cleanup = false
	return nil
}
