// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package handler implements HTTP security middleware, Web console controllers,
// and versioned JSON REST API endpoints for OpenVPN Admin.
package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/openvpn"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/service"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/store"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/version"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/web"
)

// Handler serves both the server-rendered Web console and the JSON REST API.
type Handler struct {
	cfg          config.Config
	svc          *service.Service
	renderer     *web.Renderer
	staticServer http.Handler
	loginLimiter *ipLimiter
}

// New constructs a Handler wired to svc and embedded Web assets.
func New(cfg config.Config, svc *service.Service) (*Handler, error) {
	renderer, err := web.NewRenderer()
	if err != nil {
		return nil, err
	}
	staticSrv, err := web.StaticHandler()
	if err != nil {
		return nil, err
	}
	return &Handler{
		cfg:          cfg,
		svc:          svc,
		renderer:     renderer,
		staticServer: staticSrv,
		loginLimiter: newIPLimiter(cfg.Security.LoginRateLimitRPS, cfg.Security.LoginRateLimitBurst),
	}, nil
}

// Routes builds the complete HTTP middleware chain and endpoint mux.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()

	// Health probes and embedded static assets.
	mux.HandleFunc("GET /healthz", h.handleHealth)
	mux.HandleFunc("GET /health", h.handleHealth)
	mux.Handle("GET /public/", http.StripPrefix("/public/", h.staticServer))

	// Root and Web authentication routes.
	mux.HandleFunc("GET /{$}", h.handleRoot)
	mux.HandleFunc("GET /login", h.handleLoginPage)
	mux.HandleFunc("POST /auth/login", h.requireCSRF(h.handleWebLogin))
	mux.HandleFunc("POST /auth/logout", h.requireCSRF(h.handleWebLogout))

	// Web administrator views and actions.
	mux.HandleFunc("GET /dashboard", h.requireAdmin(h.handleDashboardPage))
	mux.HandleFunc("GET /config", h.requireAdmin(h.handleConfigPage))
	mux.HandleFunc("POST /config/preview", h.requireAdmin(h.requireCSRF(h.handleWebConfigPreview)))
	mux.HandleFunc("POST /config/save", h.requireAdmin(h.requireCSRF(h.handleWebConfigSave)))
	mux.HandleFunc("POST /config/apply", h.requireAdmin(h.requireCSRF(h.handleWebConfigApply)))
	mux.HandleFunc("POST /config/rollback/{versionId}", h.requireAdmin(h.requireCSRF(h.handleWebConfigRollback)))

	mux.HandleFunc("GET /users", h.requireAdmin(h.handleUsersPage))
	mux.HandleFunc("POST /users", h.requireAdmin(h.requireCSRF(h.handleWebCreateUser)))
	mux.HandleFunc("POST /users/{id}", h.requireAdmin(h.requireCSRF(h.handleWebUpdateUser)))
	mux.HandleFunc("POST /users/{id}/reset-password", h.requireAdmin(h.requireCSRF(h.handleWebResetPassword)))
	mux.HandleFunc("POST /users/{id}/disable", h.requireAdmin(h.requireCSRF(h.handleWebDisableUser)))
	mux.HandleFunc("POST /users/{id}/enable", h.requireAdmin(h.requireCSRF(h.handleWebEnableUser)))
	mux.HandleFunc("POST /users/{id}/profiles", h.requireAdmin(h.requireCSRF(h.handleWebGenerateProfile)))
	mux.HandleFunc("GET /profiles/{id}/download", h.requireAdmin(h.handleDownloadProfile))

	mux.HandleFunc("GET /audit", h.requireAdmin(h.handleAuditPage))
	mux.HandleFunc("POST /audit/sessions/{username}/disconnect", h.requireAdmin(h.requireCSRF(h.handleWebDisconnectSession)))

	// Web self-service portal.
	mux.HandleFunc("GET /me/profile", h.requireAuth(h.handleMeProfilePage))
	mux.HandleFunc("POST /me/profile/generate", h.requireAuth(h.requireCSRF(h.handleWebMeGenerateProfile)))
	mux.HandleFunc("GET /me/profile/download/{id}", h.requireAuth(h.handleMeDownloadProfile))
	mux.HandleFunc("POST /me/password", h.requireAuth(h.requireCSRF(h.handleWebMeChangePassword)))

	// Versioned REST API (/api/v1/...) and compatible /api/... aliases.
	for _, prefix := range []string{"/api/v1", "/api"} {
		mux.HandleFunc("GET "+prefix+"/auth/csrf", h.handleAPICSRF)
		mux.HandleFunc("POST "+prefix+"/auth/login", h.requireCSRF(h.handleAPILogin))
		mux.HandleFunc("POST "+prefix+"/auth/logout", h.requireCSRF(h.handleAPILogout))
		mux.HandleFunc("GET "+prefix+"/auth/me", h.requireAuth(h.handleAPIMe))
		mux.HandleFunc("POST "+prefix+"/auth/password", h.requireAuth(h.requireCSRF(h.handleAPIChangePassword)))

		mux.HandleFunc("GET "+prefix+"/users", h.requireAdmin(h.handleAPIListUsers))
		mux.HandleFunc("POST "+prefix+"/users", h.requireAdmin(h.requireCSRF(h.handleAPICreateUser)))
		mux.HandleFunc("PATCH "+prefix+"/users/{id}", h.requireAdmin(h.requireCSRF(h.handleAPIUpdateUser)))
		mux.HandleFunc("DELETE "+prefix+"/users/{id}", h.requireAdmin(h.requireCSRF(h.handleAPIDeleteUser)))
		mux.HandleFunc("POST "+prefix+"/users/{id}/reset-password", h.requireAdmin(h.requireCSRF(h.handleAPIResetPassword)))
		mux.HandleFunc("POST "+prefix+"/users/{id}/enable", h.requireAdmin(h.requireCSRF(h.handleAPIEnableUser)))
		mux.HandleFunc("POST "+prefix+"/users/{id}/disable", h.requireAdmin(h.requireCSRF(h.handleAPIDisableUser)))

		mux.HandleFunc("GET "+prefix+"/openvpn/config", h.requireAdmin(h.handleAPIGetConfig))
		mux.HandleFunc("POST "+prefix+"/openvpn/config/preview", h.requireAdmin(h.requireCSRF(h.handleAPIConfigPreview)))
		mux.HandleFunc("POST "+prefix+"/openvpn/config/save", h.requireAdmin(h.requireCSRF(h.handleAPIConfigSave)))
		mux.HandleFunc("POST "+prefix+"/openvpn/config/apply", h.requireAdmin(h.requireCSRF(h.handleAPIConfigApply)))
		mux.HandleFunc("POST "+prefix+"/openvpn/config/rollback/{versionId}", h.requireAdmin(h.requireCSRF(h.handleAPIConfigRollback)))
		mux.HandleFunc("GET "+prefix+"/openvpn/sessions", h.requireAdmin(h.handleAPIListSessions))
		mux.HandleFunc("POST "+prefix+"/openvpn/sessions/{username}/disconnect", h.requireAdmin(h.requireCSRF(h.handleAPIDisconnectSession)))

		mux.HandleFunc("GET "+prefix+"/profiles", h.requireAdmin(h.handleAPIListProfiles))
		mux.HandleFunc("POST "+prefix+"/profiles/generate", h.requireAdmin(h.requireCSRF(h.handleAPIGenerateProfile)))
		mux.HandleFunc("GET "+prefix+"/profiles/{id}/download", h.requireAdmin(h.handleDownloadProfile))

		mux.HandleFunc("GET "+prefix+"/audit-logs", h.requireAdmin(h.handleAPIListAuditLogs))
	}

	// Fallback 404 handler distinguishing JSON API paths from HTML routes.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isAPIPath(r.URL.Path) {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "reason": "NOT_FOUND"})
			return
		}
		http.Error(w, "Not Found", http.StatusNotFound)
	})

	return h.withSecurityHeaders(h.withAuthContext(mux))
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.Store().Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":  "degraded",
			"service": "openvpn-admin",
			"error":   "database unreachable",
		})
		return
	}
	info := version.Current()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"service":  "openvpn-admin",
		"version":  info.Version,
		"commit":   info.GitCommit,
		"database": string(h.svc.Store().Dialect()),
	})
}

func (h *Handler) handleRoot(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if user.Role == model.RoleAdmin {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/me/profile", http.StatusFound)
}

func (h *Handler) baseViewData(w http.ResponseWriter, r *http.Request, title, nav string) map[string]any {
	tlsMode := "http"
	if h.cfg.Server.SecureCookies() {
		tlsMode = "https"
	}
	return map[string]any{
		"PageTitle":        title,
		"ActiveNav":        nav,
		"Version":          version.Current().Version,
		"DatabaseDriver":   string(h.svc.Store().Dialect()),
		"InstanceName":     h.cfg.OpenVPN.InstanceName,
		"ManagementSocket": h.cfg.OpenVPN.ManagementSocket,
		"TLSMode":          tlsMode,
		"CurrentUser":      currentUser(r),
		"CSRFToken":        h.ensureCSRFToken(w, r),
		"Flashes":          h.popFlashes(w, r),
	}
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if user := currentUser(r); user != nil {
		h.handleRoot(w, r)
		return
	}
	data := h.baseViewData(w, r, "登录", "login")
	data["Username"] = ""
	_ = h.renderer.Render(w, http.StatusOK, "login.html", data)
}

func (h *Handler) handleWebLogin(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if h.cfg.Security.LoginRateLimitEnabled && !h.loginLimiter.allow(ip) {
		data := h.baseViewData(w, r, "登录", "login")
		data["Flashes"] = []web.Flash{{Type: "error", Message: "登录尝试过于频繁，请稍后再试"}}
		_ = h.renderer.Render(w, http.StatusTooManyRequests, "login.html", data)
		return
	}

	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	user, sess, reason, err := h.svc.LoginWeb(r.Context(), username, password, ip, r.UserAgent())
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if reason != model.ReasonOK {
		data := h.baseViewData(w, r, "登录", "login")
		data["Username"] = username
		data["Flashes"] = []web.Flash{{Type: "error", Message: "用户名或密码错误，或账号已被停用"}}
		_ = h.renderer.Render(w, http.StatusUnauthorized, "login.html", data)
		return
	}

	h.setSessionCookie(w, sess)
	if user.Role == model.RoleAdmin {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/me/profile", http.StatusFound)
}

func (h *Handler) handleWebLogout(w http.ResponseWriter, r *http.Request) {
	if sess := currentSession(r); sess != nil {
		_ = h.svc.LogoutWeb(r.Context(), sess.ID)
	}
	h.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (h *Handler) handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	dash, err := h.svc.BuildDashboard(r.Context())
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	data := h.baseViewData(w, r, "总览", "dashboard")
	data["Dashboard"] = dash
	_ = h.renderer.Render(w, http.StatusOK, "dashboard.html", data)
}

func (h *Handler) handleConfigPage(w http.ResponseWriter, r *http.Request) {
	form, err := h.svc.ReadConfigForm(r.Context())
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	versions, _ := h.svc.Store().ListConfigVersions(r.Context(), 20)
	data := h.baseViewData(w, r, "配置", "config")
	data["Form"] = form
	data["Versions"] = versions
	data["DiffText"] = ""
	data["ValidationStatus"] = "ok"
	data["ValidationMessage"] = "就绪"
	_ = h.renderer.Render(w, http.StatusOK, "config.html", data)
}

func (h *Handler) handleWebConfigPreview(w http.ResponseWriter, r *http.Request) {
	form := parseConfigFormRequest(r)
	versions, _ := h.svc.Store().ListConfigVersions(r.Context(), 20)
	data := h.baseViewData(w, r, "配置", "config")
	data["Form"] = form
	data["Versions"] = versions

	preview, err := h.svc.PreviewConfig(form)
	if err != nil {
		data["DiffText"] = ""
		data["ValidationStatus"] = "error"
		data["ValidationMessage"] = err.Error()
		_ = h.renderer.Render(w, http.StatusBadRequest, "config.html", data)
		return
	}
	data["DiffText"] = preview.Diff
	data["ValidationStatus"] = "warning"
	data["ValidationMessage"] = "仅预览未落盘"
	_ = h.renderer.Render(w, http.StatusOK, "config.html", data)
}

func (h *Handler) handleWebConfigSave(w http.ResponseWriter, r *http.Request) {
	form := parseConfigFormRequest(r)
	if _, _, err := h.svc.SaveConfig(r.Context(), form, false, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "保存失败："+err.Error())
		http.Redirect(w, r, "/config", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "配置草稿已保存")
	http.Redirect(w, r, "/config", http.StatusFound)
}

func (h *Handler) handleWebConfigApply(w http.ResponseWriter, r *http.Request) {
	form := parseConfigFormRequest(r)
	if _, _, err := h.svc.SaveConfig(r.Context(), form, true, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "应用失败："+err.Error())
		http.Redirect(w, r, "/config", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "配置已保存并标记应用")
	http.Redirect(w, r, "/config", http.StatusFound)
}

func (h *Handler) handleWebConfigRollback(w http.ResponseWriter, r *http.Request) {
	versionID := r.PathValue("versionId")
	if _, err := h.svc.RollbackConfig(r.Context(), versionID, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "回滚失败："+err.Error())
		http.Redirect(w, r, "/config", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "已回滚配置版本")
	http.Redirect(w, r, "/config", http.StatusFound)
}

func (h *Handler) handleUsersPage(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.Store().ListUsers(r.Context(), false)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var selected *model.User
	if selID := strings.TrimSpace(r.URL.Query().Get("selected")); selID != "" {
		selected, _ = h.svc.Store().GetUserByID(r.Context(), selID)
	}
	exports, _ := h.svc.Store().ListProfileExports(r.Context(), "", 10)

	data := h.baseViewData(w, r, "用户", "users")
	data["Users"] = users
	data["SelectedUser"] = selected
	data["Exports"] = exports
	_ = h.renderer.Render(w, http.StatusOK, "users.html", data)
}

func (h *Handler) handleWebCreateUser(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	expAt := parseOptionalDateTime(r.FormValue("expiresAt"))
	_, err := h.svc.CreateUser(r.Context(), service.CreateUserInput{
		Username:    r.FormValue("username"),
		Password:    r.FormValue("password"),
		Role:        model.Role(r.FormValue("role")),
		Status:      model.UserStatus(r.FormValue("status")),
		DisplayName: r.FormValue("displayName"),
		Note:        r.FormValue("note"),
		ExpiresAt:   expAt,
	}, h.actorFromReq(r))
	if err != nil {
		h.setFlash(w, "error", "创建用户失败："+err.Error())
		http.Redirect(w, r, "/users", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "用户已创建并同步认证缓存")
	http.Redirect(w, r, "/users", http.StatusFound)
}

func (h *Handler) handleWebUpdateUser(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	display := r.FormValue("displayName")
	role := model.Role(r.FormValue("role"))
	status := model.UserStatus(r.FormValue("status"))
	note := r.FormValue("note")
	rawExp := strings.TrimSpace(r.FormValue("expiresAt"))
	expAt := parseOptionalDateTime(rawExp)

	_, err := h.svc.UpdateUser(r.Context(), id, service.UpdateUserInput{
		DisplayName:  &display,
		Role:         &role,
		Status:       &status,
		Note:         &note,
		ExpiresAt:    expAt,
		ClearExpires: rawExp == "",
		NewPassword:  r.FormValue("password"),
	}, h.actorFromReq(r))
	if err != nil {
		h.setFlash(w, "error", "更新失败："+err.Error())
		http.Redirect(w, r, "/users?selected="+id, http.StatusFound)
		return
	}
	h.setFlash(w, "success", "用户信息已更新")
	http.Redirect(w, r, "/users?selected="+id, http.StatusFound)
}

func (h *Handler) handleWebResetPassword(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if _, err := h.svc.ResetPassword(r.Context(), id, r.FormValue("password"), h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "重置密码失败："+err.Error())
		http.Redirect(w, r, "/users?selected="+id, http.StatusFound)
		return
	}
	h.setFlash(w, "success", "用户密码已重置")
	http.Redirect(w, r, "/users?selected="+id, http.StatusFound)
}

func (h *Handler) handleWebDisableUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.svc.SetUserStatus(r.Context(), id, model.StatusDisabled, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "禁用失败："+err.Error())
		http.Redirect(w, r, "/users", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "用户已禁用")
	http.Redirect(w, r, "/users", http.StatusFound)
}

func (h *Handler) handleWebEnableUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.svc.SetUserStatus(r.Context(), id, model.StatusActive, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "启用失败："+err.Error())
		http.Redirect(w, r, "/users", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "用户已启用")
	http.Redirect(w, r, "/users", http.StatusFound)
}

func (h *Handler) handleWebGenerateProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	format := model.ProfileFormat(r.FormValue("format"))
	if _, err := h.svc.GenerateProfile(r.Context(), id, r.FormValue("remote"), format, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "生成客户端配置失败："+err.Error())
		http.Redirect(w, r, "/users", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "客户端配置包已生成")
	http.Redirect(w, r, "/users", http.StatusFound)
}

func (h *Handler) handleDownloadProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	exp, content, err := h.svc.DownloadProfile(r.Context(), id, h.actorFromReq(r))
	if err != nil {
		if isAPIPath(r.URL.Path) {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "reason": "EXPORT_NOT_FOUND"})
			return
		}
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	serveExportBytes(w, exp, content)
}

func (h *Handler) handleAuditPage(w http.ResponseWriter, r *http.Request) {
	logs, err := h.svc.Store().ListAuditLogs(r.Context(), store.AuditFilter{Limit: 100})
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var failures []model.AuditLog
	for _, item := range logs {
		if item.ActionType == "auth.login_failed" || item.ActionType == "vpn.auth_failed" {
			failures = append(failures, item)
			if len(failures) == 10 {
				break
			}
		}
	}
	sessions, _ := openvpn.QuerySessions(r.Context(), h.cfg.OpenVPN.ManagementSocket, h.cfg.OpenVPN.StatusPath)

	data := h.baseViewData(w, r, "审计与会话", "audit")
	data["AuditLogs"] = logs
	data["AuthFailures"] = failures
	data["OnlineSessions"] = sessions
	_ = h.renderer.Render(w, http.StatusOK, "audit.html", data)
}

func (h *Handler) handleWebDisconnectSession(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	delivered, err := h.svc.DisconnectSession(r.Context(), username, h.actorFromReq(r))
	if err != nil {
		h.setFlash(w, "error", "断开会话失败："+err.Error())
		http.Redirect(w, r, "/audit", http.StatusFound)
		return
	}
	if delivered {
		h.setFlash(w, "success", fmt.Sprintf("已通过管理套接字断开 %s 的连接", username))
	} else {
		h.setFlash(w, "success", fmt.Sprintf("已记录 %s 的断开请求（当前未挂载实时管理套接字）", username))
	}
	http.Redirect(w, r, "/audit", http.StatusFound)
}

func (h *Handler) handleMeProfilePage(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	downloads, _ := h.svc.Store().ListProfileExports(r.Context(), user.ID, 20)
	allSessions, _ := openvpn.QuerySessions(r.Context(), h.cfg.OpenVPN.ManagementSocket, h.cfg.OpenVPN.StatusPath)
	var mySessions []model.VPNSession
	for _, s := range allSessions {
		if s.Username == user.Username || s.CommonName == user.Username {
			mySessions = append(mySessions, s)
		}
	}

	data := h.baseViewData(w, r, "我的配置", "me")
	data["Downloads"] = downloads
	data["MySessions"] = mySessions
	_ = h.renderer.Render(w, http.StatusOK, "me_profile.html", data)
}

func (h *Handler) handleWebMeGenerateProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := currentUser(r)
	format := model.ProfileFormat(r.FormValue("format"))
	if _, err := h.svc.GenerateProfile(r.Context(), user.ID, r.FormValue("remote"), format, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "生成配置失败："+err.Error())
		http.Redirect(w, r, "/me/profile", http.StatusFound)
		return
	}
	h.setFlash(w, "success", "最新客户端连接配置已生成")
	http.Redirect(w, r, "/me/profile", http.StatusFound)
}

func (h *Handler) handleMeDownloadProfile(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id := r.PathValue("id")
	meta, err := h.svc.Store().GetProfileExport(r.Context(), id)
	if err != nil || meta.UserID != user.ID {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	exp, content, err := h.svc.DownloadProfile(r.Context(), id, h.actorFromReq(r))
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	serveExportBytes(w, exp, content)
}

func (h *Handler) handleWebMeChangePassword(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := currentUser(r)
	curPass := r.FormValue("currentPassword")
	newPass := r.FormValue("newPassword")
	if !crypto.VerifyPassword(curPass, user.PasswordHash) {
		h.setFlash(w, "error", "当前密码验证失败")
		http.Redirect(w, r, "/me/profile", http.StatusFound)
		return
	}
	if _, err := h.svc.ResetPassword(r.Context(), user.ID, newPass, h.actorFromReq(r)); err != nil {
		h.setFlash(w, "error", "修改密码失败："+err.Error())
		http.Redirect(w, r, "/me/profile", http.StatusFound)
		return
	}
	h.clearSessionCookie(w)
	h.setFlash(w, "success", "密码已更新，请使用新密码重新登录")
	http.Redirect(w, r, "/login", http.StatusFound)
}

// JSON REST API handlers.

func (h *Handler) handleAPICSRF(w http.ResponseWriter, r *http.Request) {
	tok := h.ensureCSRFToken(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"csrfToken": tok})
}

func (h *Handler) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if h.cfg.Security.LoginRateLimitEnabled && !h.loginLimiter.allow(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "reason": "RATE_LIMITED"})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}

	user, sess, reason, err := h.svc.LoginWeb(r.Context(), req.Username, req.Password, ip, r.UserAgent())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "reason": "INTERNAL_ERROR"})
		return
	}
	if reason != model.ReasonOK {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "reason": reason})
		return
	}

	h.setSessionCookie(w, sess)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"user":      user,
		"csrfToken": sess.CSRFToken,
	})
}

func (h *Handler) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	if sess := currentSession(r); sess != nil {
		_ = h.svc.LogoutWeb(r.Context(), sess.ID)
	}
	h.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleAPIMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": currentUser(r)})
}

func (h *Handler) handleAPIChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	user := currentUser(r)
	if !crypto.VerifyPassword(req.CurrentPassword, user.PasswordHash) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "reason": model.ReasonInvalidPassword})
		return
	}
	if _, err := h.svc.ResetPassword(r.Context(), user.ID, req.NewPassword, h.actorFromReq(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	h.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleAPIListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.Store().ListUsers(r.Context(), false)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if users == nil {
		users = []model.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (h *Handler) handleAPICreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string     `json:"username"`
		Password    string     `json:"password"`
		Role        model.Role `json:"role"`
		DisplayName string     `json:"displayName"`
		Note        string     `json:"note"`
		ExpiresAt   *time.Time `json:"expiresAt"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	user, err := h.svc.CreateUser(r.Context(), service.CreateUserInput{
		Username:    req.Username,
		Password:    req.Password,
		Role:        req.Role,
		DisplayName: req.DisplayName,
		Note:        req.Note,
		ExpiresAt:   req.ExpiresAt,
	}, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIUpdateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName  *string           `json:"displayName"`
		Role         *model.Role       `json:"role"`
		Status       *model.UserStatus `json:"status"`
		Note         *string           `json:"note"`
		ExpiresAt    *time.Time        `json:"expiresAt"`
		ClearExpires bool              `json:"clearExpires"`
		Password     string            `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	user, err := h.svc.UpdateUser(r.Context(), r.PathValue("id"), service.UpdateUserInput{
		DisplayName:  req.DisplayName,
		Role:         req.Role,
		Status:       req.Status,
		Note:         req.Note,
		ExpiresAt:    req.ExpiresAt,
		ClearExpires: req.ClearExpires,
		NewPassword:  req.Password,
	}, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIDeleteUser(w http.ResponseWriter, r *http.Request) {
	user, err := h.svc.SetUserStatus(r.Context(), r.PathValue("id"), model.StatusDeleted, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	user, err := h.svc.ResetPassword(r.Context(), r.PathValue("id"), req.Password, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIEnableUser(w http.ResponseWriter, r *http.Request) {
	user, err := h.svc.SetUserStatus(r.Context(), r.PathValue("id"), model.StatusActive, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIDisableUser(w http.ResponseWriter, r *http.Request) {
	user, err := h.svc.SetUserStatus(r.Context(), r.PathValue("id"), model.StatusDisabled, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (h *Handler) handleAPIGetConfig(w http.ResponseWriter, r *http.Request) {
	form, err := h.svc.ReadConfigForm(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	versions, err := h.svc.Store().ListConfigVersions(r.Context(), 20)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if versions == nil {
		versions = []model.ConfigVersion{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"config":   form,
		"versions": versions,
	})
}

func (h *Handler) handleAPIConfigPreview(w http.ResponseWriter, r *http.Request) {
	var form openvpn.ConfigForm
	if err := decodeJSON(r, &form); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	preview, err := h.svc.PreviewConfig(form)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "preview": preview})
}

func (h *Handler) handleAPIConfigSave(w http.ResponseWriter, r *http.Request) {
	var form openvpn.ConfigForm
	if err := decodeJSON(r, &form); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	preview, ver, err := h.svc.SaveConfig(r.Context(), form, false, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "diff": preview.Diff, "version": ver})
}

func (h *Handler) handleAPIConfigApply(w http.ResponseWriter, r *http.Request) {
	var form openvpn.ConfigForm
	if err := decodeJSON(r, &form); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	preview, ver, err := h.svc.SaveConfig(r.Context(), form, true, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "diff": preview.Diff, "version": ver})
}

func (h *Handler) handleAPIConfigRollback(w http.ResponseWriter, r *http.Request) {
	ver, err := h.svc.RollbackConfig(r.Context(), r.PathValue("versionId"), h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": ver})
}

func (h *Handler) handleAPIListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, state := openvpn.QuerySessions(r.Context(), h.cfg.OpenVPN.ManagementSocket, h.cfg.OpenVPN.StatusPath)
	if sessions == nil {
		sessions = []model.VPNSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": state, "sessions": sessions})
}

func (h *Handler) handleAPIDisconnectSession(w http.ResponseWriter, r *http.Request) {
	delivered, err := h.svc.DisconnectSession(r.Context(), r.PathValue("username"), h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "delivered": delivered})
}

func (h *Handler) handleAPIListProfiles(w http.ResponseWriter, r *http.Request) {
	exports, err := h.svc.Store().ListProfileExports(r.Context(), "", 50)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if exports == nil {
		exports = []model.ProfileExport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exports": exports})
}

func (h *Handler) handleAPIGenerateProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string              `json:"userId"`
		Remote string              `json:"remote"`
		Format model.ProfileFormat `json:"format"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "INVALID_JSON"})
		return
	}
	generated, err := h.svc.GenerateProfile(r.Context(), req.UserID, req.Remote, req.Format, h.actorFromReq(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"profile": generated,
	})
}

func (h *Handler) handleAPIListAuditLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := h.svc.Store().ListAuditLogs(r.Context(), store.AuditFilter{
		ActionType: r.URL.Query().Get("actionType"),
		Limit:      100,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if logs == nil {
		logs = []model.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auditLogs": logs})
}

// Request parsing and response helpers.

func (h *Handler) setSessionCookie(w http.ResponseWriter, sess *model.Session) {
	maxAge := int(time.Until(sess.ExpiresAt).Seconds())
	if maxAge <= 0 {
		maxAge = int(h.cfg.Security.SessionTTL.Seconds())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.Security.SessionCookieName,
		Value:    crypto.SignValue(sess.ID, h.cfg.Security.SessionSecret),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.Server.SecureCookies(),
		MaxAge:   maxAge,
	})
}

func (h *Handler) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.Security.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.Server.SecureCookies(),
		MaxAge:   -1,
	})
}

func (h *Handler) actorFromReq(r *http.Request) service.Actor {
	u := currentUser(r)
	if u == nil {
		return service.Actor{Username: "anonymous", Role: "anonymous", RemoteAddr: h.clientIP(r)}
	}
	return service.Actor{
		UserID:     u.ID,
		Username:   u.Username,
		Role:       string(u.Role),
		RemoteAddr: h.clientIP(r),
	}
}

func parseConfigFormRequest(r *http.Request) openvpn.ConfigForm {
	_ = r.ParseForm()
	redir := r.FormValue("redirectGateway") == "true" || r.FormValue("redirectGateway") == "on"
	ciphers := strings.TrimSpace(r.FormValue("dataCiphers"))
	if ciphers == "" {
		ciphers = strings.TrimSpace(r.FormValue("cipher"))
	}
	return openvpn.ConfigForm{
		BindAddress:     r.FormValue("bindAddress"),
		Port:            r.FormValue("port"),
		Protocol:        r.FormValue("protocol"),
		Network:         r.FormValue("network"),
		DNSServers:      r.FormValue("dnsServers"),
		PushRoutes:      r.FormValue("pushRoutes"),
		RedirectGateway: redir,
		DataCiphers:     ciphers,
		Auth:            r.FormValue("auth"),
		CCDPath:         r.FormValue("ccdPath"),
		LogPath:         r.FormValue("logPath"),
		TLSMode:         r.FormValue("tlsMode"),
		Keepalive:       r.FormValue("keepalive"),
		RawExtra:        r.FormValue("rawExtra"),
	}
}

func parseOptionalDateTime(raw string) *time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02T15:04", time.RFC3339} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func serveExportBytes(w http.ResponseWriter, exp *model.ProfileExport, content []byte) {
	fileName := filepath.Base(exp.ArtifactPath)
	if exp.Format == model.FormatZip {
		w.Header().Set("Content-Type", "application/zip")
	} else {
		w.Header().Set("Content-Type", "application/x-openvpn-profile; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "reason": "NOT_FOUND", "message": err.Error()})
	case errors.Is(err, model.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "reason": "CONFLICT", "message": err.Error()})
	case errors.Is(err, model.ErrValidation):
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "VALIDATION_ERROR", "message": err.Error()})
	case errors.Is(err, model.ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "reason": "FORBIDDEN"})
	case errors.Is(err, model.ErrUnauthorized):
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "reason": "AUTH_REQUIRED"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "reason": "INTERNAL_ERROR"})
	}
}
