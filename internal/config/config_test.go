// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadWithEnvOverridesAndYAML(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
environment: "development"
server:
  port: 4000
database:
  driver: "mysql"
  mysql:
    host: "10.0.0.25"
    port: 3306
    name: "ovpn_prod"
    user: "ovpn_user"
    password: "secret"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	env := map[string]string{
		"APP_PORT":   "8088",
		"MYSQL_PORT": "3307",
	}
	cfg, err := LoadWithEnv(yamlPath, func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadWithEnv() unexpected error: %v", err)
	}

	if cfg.Server.Port != 8088 {
		t.Errorf("Server.Port = %d, want 8088", cfg.Server.Port)
	}
	if cfg.Database.Driver != DriverMySQL {
		t.Errorf("Database.Driver = %q, want %q", cfg.Database.Driver, DriverMySQL)
	}
	if cfg.Database.MySQL.Port != 3307 {
		t.Errorf("Database.MySQL.Port = %d, want 3307", cfg.Database.MySQL.Port)
	}
	dsn := cfg.Database.MySQL.FormatDSN()
	if !strings.Contains(dsn, "10.0.0.25:3307") || !strings.Contains(dsn, "charset=utf8mb4") {
		t.Errorf("FormatDSN() = %q, missing expected host/charset parameters", dsn)
	}
}

func TestRejectExplicitNullAndUnknownFields(t *testing.T) {
	dir := t.TempDir()

	nullFile := filepath.Join(dir, "null.yaml")
	_ = os.WriteFile(nullFile, []byte("openvpn:\n  public_host: null\n"), 0o600)
	if _, err := LoadWithEnv(nullFile, func(string) (string, bool) { return "", false }); err == nil {
		t.Error("LoadWithEnv(null.yaml) = nil error, want explicit null rejection")
	}

	unknownFile := filepath.Join(dir, "unknown.yaml")
	_ = os.WriteFile(unknownFile, []byte("unknown_section: true\n"), 0o600)
	if _, err := LoadWithEnv(unknownFile, func(string) (string, bool) { return "", false }); err == nil {
		t.Error("LoadWithEnv(unknown.yaml) = nil error, want unknown field rejection")
	}
}

func TestValidateProduction(t *testing.T) {
	base := Default()
	base.Environment = "production"
	if err := base.Validate(); err == nil {
		t.Error("Validate() on insecure production config = nil, want error")
	}

	base.Server.BaseURL = "https://vpn-admin.example.com"
	base.Server.TrustProxy = true
	base.Security.SessionSecret = "0123456789abcdef0123456789abcdef-strong"
	base.Security.BootstrapAdminPassword = "StrongAdminPassword!2026"
	if err := base.Validate(); err != nil {
		t.Errorf("Validate() on valid production config unexpected error: %v", err)
	}
}
