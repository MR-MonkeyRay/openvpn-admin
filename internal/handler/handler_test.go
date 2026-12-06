// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/service"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/store"
)

type testServer struct {
	srv     *httptest.Server
	client  *http.Client
	dir     string
	service *service.Service
}

func startTestServer(t *testing.T) *testServer {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.SQLite.Path = filepath.Join(dir, "app.db")
	cfg.AuthCache.Path = filepath.Join(dir, "auth-cache.db")
	cfg.OpenVPN.ServerConfPath = filepath.Join(dir, "server.conf")
	cfg.OpenVPN.ExportDir = filepath.Join(dir, "exports")
	cfg.Security.BootstrapAdminUsername = "admin"
	cfg.Security.BootstrapAdminPassword = "admin-pass-123"
	cfg.Security.LoginRateLimitBurst = 50

	st, err := store.NewSQLite(cfg.Database.SQLite.Path, 5*time.Second)
	if err != nil {
		t.Fatalf("NewSQLite() error: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cw, err := authcache.OpenSnapshotWriter(cfg.AuthCache.Path)
	if err != nil {
		t.Fatalf("OpenSnapshotWriter() error: %v", err)
	}
	t.Cleanup(func() { _ = cw.Close() })

	svc := service.New(cfg, st, cw)
	if err := svc.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap() error: %v", err)
	}

	h, err := New(cfg, svc)
	if err != nil {
		t.Fatalf("New(handler) error: %v", err)
	}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &testServer{srv: srv, client: client, dir: dir, service: svc}
}

func fetchCSRF(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	resp, err := client.Get(baseURL + "/api/v1/auth/csrf")
	if err != nil {
		t.Fatalf("GET /api/v1/auth/csrf error: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode csrf response: %v", err)
	}
	return body.CSRFToken
}

func loginJSON(t *testing.T, client *http.Client, baseURL, username, password string) string {
	t.Helper()
	preCSRF := fetchCSRF(t, client, baseURL)
	payload, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/auth/login", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", preCSRF)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/auth/login error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.CSRFToken
}

func TestEndToEndHTTPAPIAndSecurityGuards(t *testing.T) {
	ts := startTestServer(t)

	// Health check.
	healthResp, err := ts.client.Get(ts.srv.URL + "/healthz")
	if err != nil || healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = (%v, %v)", healthResp, err)
	}
	healthResp.Body.Close()

	// Unauthenticated root redirects to /login; unauthenticated API returns 401 JSON.
	rootResp, _ := ts.client.Get(ts.srv.URL + "/")
	if rootResp.StatusCode != http.StatusFound || rootResp.Header.Get("Location") != "/login" {
		t.Errorf("GET / unauthenticated = (%d, %q), want 302 -> /login", rootResp.StatusCode, rootResp.Header.Get("Location"))
	}
	rootResp.Body.Close()

	unauthAPI, _ := ts.client.Get(ts.srv.URL + "/api/v1/users")
	if unauthAPI.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/v1/users unauthenticated = %d, want 401", unauthAPI.StatusCode)
	}
	unauthAPI.Body.Close()

	// Admin login.
	csrf := loginJSON(t, ts.client, ts.srv.URL, "admin", "admin-pass-123")

	// Reject mutating API without CSRF header.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, ts.srv.URL+"/api/v1/users", strings.NewReader(`{"username":"mallory","password":"password123"}`))
	noCSRFReq.Header.Set("Content-Type", "application/json")
	noCSRFResp, _ := ts.client.Do(noCSRFReq)
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Errorf("POST without CSRF = %d, want 403", noCSRFResp.StatusCode)
	}
	noCSRFResp.Body.Close()

	// Create standard user via API with valid CSRF token.
	createPayload := `{"username":"alice","password":"alice-pass-123","role":"user","displayName":"Alice"}`
	createReq, _ := http.NewRequest(http.MethodPost, ts.srv.URL+"/api/v1/users", strings.NewReader(createPayload))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-CSRF-Token", csrf)
	createResp, err := ts.client.Do(createReq)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/users = (%v, %v), want 201", createResp, err)
	}
	var created struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	createResp.Body.Close()

	// Generate and download profile via API.
	_ = os.WriteFile(filepath.Join(ts.dir, "ca.crt"), []byte("CA_CERT\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ts.dir, "tls-crypt.key"), []byte("TLS_KEY\n"), 0o600)

	genReq, _ := http.NewRequest(http.MethodPost, ts.srv.URL+"/api/v1/profiles/generate",
		strings.NewReader(`{"userId":"`+created.User.ID+`","remote":"vpn.example.org","format":"inline_ovpn"}`))
	genReq.Header.Set("Content-Type", "application/json")
	genReq.Header.Set("X-CSRF-Token", csrf)
	genResp, _ := ts.client.Do(genReq)
	if genResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/profiles/generate = %d, want 201", genResp.StatusCode)
	}
	var genBody struct {
		Profile struct {
			Export struct {
				ID string `json:"id"`
			} `json:"export"`
		} `json:"profile"`
	}
	_ = json.NewDecoder(genResp.Body).Decode(&genBody)
	genResp.Body.Close()

	dlResp, _ := ts.client.Get(ts.srv.URL + "/api/v1/profiles/" + genBody.Profile.Export.ID + "/download")
	if dlResp.StatusCode != http.StatusOK {
		t.Errorf("GET profile download = %d, want 200", dlResp.StatusCode)
	}
	dlResp.Body.Close()

	// Verify admin HTML views render cleanly with HTTP 200.
	for _, page := range []string{"/dashboard", "/config", "/users", "/audit", "/me/profile"} {
		resp, err := ts.client.Get(ts.srv.URL + page)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = (%v, %v), want 200", page, resp, err)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}

	// Non-admin user receives 403 on admin endpoints.
	userJar, _ := cookiejar.New(nil)
	aliceClient := &http.Client{Jar: userJar}
	_ = loginJSON(t, aliceClient, ts.srv.URL, "alice", "alice-pass-123")
	forbidResp, _ := aliceClient.Get(ts.srv.URL + "/api/v1/users")
	if forbidResp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /api/v1/users as standard user = %d, want 403", forbidResp.StatusCode)
	}
	forbidResp.Body.Close()
}
