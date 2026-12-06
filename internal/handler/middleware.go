// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package handler implements HTTP security middleware, Web console controllers,
// and versioned JSON REST API endpoints for OpenVPN Admin.
package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/crypto"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/web"
)

type ctxKey int

const (
	ctxKeyUser ctxKey = iota
	ctxKeySession
	ctxKeyCSRFToken
)

// ipLimiter tracks per-IP token buckets with automatic stale-entry eviction.
type ipLimiter struct {
	mu      sync.Mutex
	rps     rate.Limit
	burst   int
	clients map[string]*clientBucket
}

type clientBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func newIPLimiter(rps float64, burst int) *ipLimiter {
	if rps <= 0 {
		rps = 2.0
	}
	if burst < 1 {
		burst = 10
	}
	return &ipLimiter{
		rps:     rate.Limit(rps),
		burst:   burst,
		clients: make(map[string]*clientBucket),
	}
}

func (l *ipLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.clients) > 2048 {
		for k, v := range l.clients {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(l.clients, k)
			}
		}
	}
	b, ok := l.clients[ip]
	if !ok {
		b = &clientBucket{limiter: rate.NewLimiter(l.rps, l.burst)}
		l.clients[ip] = b
	}
	b.lastSeen = now
	return b.limiter.Allow()
}

func (h *Handler) withSecurityHeaders(next http.Handler) http.Handler {
	secure := h.cfg.Server.SecureCookies()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:")
		if secure {
			w.Header().Set("Strict-Transport-Security", "max-age=15552000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) withAuthContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var activeToken string

		if c, err := r.Cookie(h.cfg.Security.SessionCookieName); err == nil {
			if sessID, ok := crypto.VerifySignedValue(c.Value, h.cfg.Security.SessionSecret); ok {
				if sess, sErr := h.svc.Store().GetSession(ctx, sessID, time.Now().UTC()); sErr == nil {
					if user, uErr := h.svc.Store().GetUserByID(ctx, sess.UserID); uErr == nil {
						if canAuth, _ := user.CanAuthenticate(time.Now().UTC()); canAuth {
							ctx = context.WithValue(ctx, ctxKeyUser, user)
							ctx = context.WithValue(ctx, ctxKeySession, sess)
							activeToken = sess.CSRFToken
						}
					}
				}
			}
		}

		// Fall back to a signed anonymous pre-login CSRF cookie when unauthenticated.
		if activeToken == "" {
			if c, err := r.Cookie(h.csrfCookieName()); err == nil {
				if tok, ok := crypto.VerifySignedValue(c.Value, h.cfg.Security.SessionSecret); ok {
					activeToken = tok
				}
			}
		}

		if activeToken != "" {
			ctx = context.WithValue(ctx, ctxKeyCSRFToken, activeToken)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *Handler) ensureCSRFToken(w http.ResponseWriter, r *http.Request) string {
	if tok, ok := r.Context().Value(ctxKeyCSRFToken).(string); ok && tok != "" {
		return tok
	}
	tok, err := crypto.RandomHex(24)
	if err != nil {
		tok = "fallback-csrf-token"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.csrfCookieName(),
		Value:    crypto.SignValue(tok, h.cfg.Security.SessionSecret),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.Server.SecureCookies(),
		MaxAge:   3600,
	})
	return tok
}

func (h *Handler) verifyCSRF(r *http.Request) bool {
	expected, _ := r.Context().Value(ctxKeyCSRFToken).(string)
	if expected == "" {
		return false
	}

	if hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token")); hdr != "" {
		return crypto.ConstantTimeEqual(hdr, expected)
	}

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var payload struct {
			CSRFToken string `json:"csrfToken"`
			AltCSRF   string `json:"_csrf"`
		}
		if err := json.Unmarshal(raw, &payload); err == nil {
			cand := payload.CSRFToken
			if cand == "" {
				cand = payload.AltCSRF
			}
			return crypto.ConstantTimeEqual(cand, expected)
		}
		return false
	}

	_ = r.ParseForm()
	cand := r.FormValue("csrfToken")
	if cand == "" {
		cand = r.FormValue("_csrf")
	}
	return crypto.ConstantTimeEqual(cand, expected)
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r) == nil {
			if isAPIPath(r.URL.Path) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "reason": "AUTH_REQUIRED"})
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := currentUser(r)
		if user == nil {
			if isAPIPath(r.URL.Path) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "reason": "AUTH_REQUIRED"})
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if user.Role != model.RoleAdmin {
			if isAPIPath(r.URL.Path) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "reason": "FORBIDDEN"})
				return
			}
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.verifyCSRF(r) {
			if isAPIPath(r.URL.Path) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "reason": "CSRF_INVALID"})
				return
			}
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *Handler) clientIP(r *http.Request) string {
	if h.cfg.Server.TrustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			return xrip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (h *Handler) setFlash(w http.ResponseWriter, kind, message string) {
	raw, err := json.Marshal(web.Flash{Type: kind, Message: message})
	if err != nil {
		return
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     h.flashCookieName(),
		Value:    crypto.SignValue(encoded, h.cfg.Security.SessionSecret),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.Server.SecureCookies(),
		MaxAge:   60,
	})
}

func (h *Handler) popFlashes(w http.ResponseWriter, r *http.Request) []web.Flash {
	c, err := r.Cookie(h.flashCookieName())
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.flashCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.Server.SecureCookies(),
		MaxAge:   -1,
	})
	encoded, ok := crypto.VerifySignedValue(c.Value, h.cfg.Security.SessionSecret)
	if !ok {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil
	}
	var f web.Flash
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil
	}
	return []web.Flash{f}
}

func (h *Handler) csrfCookieName() string {
	return h.cfg.Security.SessionCookieName + ".csrf"
}

func (h *Handler) flashCookieName() string {
	return h.cfg.Security.SessionCookieName + ".flash"
}

func currentUser(r *http.Request) *model.User {
	u, _ := r.Context().Value(ctxKeyUser).(*model.User)
	return u
}

func currentSession(r *http.Request) *model.Session {
	s, _ := r.Context().Value(ctxKeySession).(*model.Session)
	return s
}

func isAPIPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/")
}
