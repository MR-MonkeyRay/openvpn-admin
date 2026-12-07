// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package config loads, merges, and validates OpenVPN Admin runtime settings
// from YAML configuration files and environment variable overrides.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"go.yaml.in/yaml/v4"
)

// Supported database driver names.
const (
	DriverSQLite = "sqlite"
	DriverMySQL  = "mysql"
)

// Config holds the complete runtime configuration for the OpenVPN Admin server.
type Config struct {
	Environment string         `yaml:"environment"`
	Server      ServerConfig   `yaml:"server"`
	Database    DatabaseConfig `yaml:"database"`
	AuthCache   AuthCacheCfg   `yaml:"auth_cache"`
	Security    SecurityConfig `yaml:"security"`
	OpenVPN     OpenVPNConfig  `yaml:"openvpn"`
}

// ServerConfig configures the HTTP listener, reverse-proxy trust, and timeouts.
type ServerConfig struct {
	Host              string        `yaml:"host"`
	Port              int           `yaml:"port"`
	BaseURL           string        `yaml:"base_url"`
	TrustProxy        bool          `yaml:"trust_proxy"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
}

// ListenAddr returns the formatted TCP listen address ("host:port").
func (s ServerConfig) ListenAddr() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

// SecureCookies reports whether BaseURL uses HTTPS.
func (s ServerConfig) SecureCookies() bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.BaseURL)), "https://")
}

// DatabaseConfig selects and configures either SQLite or MySQL 5.7+.
type DatabaseConfig struct {
	Driver string       `yaml:"driver"`
	SQLite SQLiteConfig `yaml:"sqlite"`
	MySQL  MySQLConfig  `yaml:"mysql"`
}

// SQLiteConfig configures the embedded pure-Go SQLite database file.
type SQLiteConfig struct {
	Path        string        `yaml:"path"`
	BusyTimeout time.Duration `yaml:"busy_timeout"`
}

// MySQLConfig configures connectivity and connection pooling for MySQL 5.7+.
type MySQLConfig struct {
	DSN             string        `yaml:"dsn"`
	Host            string        `yaml:"host"`
	Port            int           `yaml:"port"`
	Name            string        `yaml:"name"`
	User            string        `yaml:"user"`
	Password        string        `yaml:"password"`
	TLS             string        `yaml:"tls"`
	MaxOpenConns    int           `yaml:"max_open_conns"`
	MaxIdleConns    int           `yaml:"max_idle_conns"`
	ConnMaxLifetime time.Duration `yaml:"conn_max_lifetime"`
	ConnectTimeout  time.Duration `yaml:"connect_timeout"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
}

// FormatDSN builds a MySQL 5.7 compatible go-sql-driver/mysql DSN string.
// When DSN is non-empty after trimming whitespace, the trimmed DSN is returned.
func (m MySQLConfig) FormatDSN() string {
	if strings.TrimSpace(m.DSN) != "" {
		return strings.TrimSpace(m.DSN)
	}

	mc := mysql.NewConfig()
	mc.User = m.User
	mc.Passwd = m.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	mc.DBName = m.Name
	mc.AllowNativePasswords = true
	mc.Timeout = m.ConnectTimeout
	mc.ReadTimeout = m.ReadTimeout
	mc.WriteTimeout = m.WriteTimeout
	if m.TLS != "" && m.TLS != "false" {
		mc.TLSConfig = m.TLS
	}
	mc.Collation = "utf8mb4_unicode_ci"
	mc.Params = map[string]string{
		"charset":  "utf8mb4",
		"sql_mode": "'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
	}
	return mc.FormatDSN()
}

// AuthCacheCfg configures the read-only SQLite authentication snapshot shared
// with the OpenVPN auth-user-pass-verify process.
type AuthCacheCfg struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

// SecurityConfig controls session cookies, rate limiting, and bootstrap admin.
type SecurityConfig struct {
	SessionSecret          string        `yaml:"session_secret"`
	SessionCookieName      string        `yaml:"session_cookie_name"`
	SessionTTL             time.Duration `yaml:"session_ttl"`
	LoginRateLimitEnabled  bool          `yaml:"login_rate_limit_enabled"`
	LoginRateLimitRPS      float64       `yaml:"login_rate_limit_rps"`
	LoginRateLimitBurst    int           `yaml:"login_rate_limit_burst"`
	BootstrapAdminUsername string        `yaml:"bootstrap_admin_username"`
	BootstrapAdminPassword string        `yaml:"bootstrap_admin_password"`
}

// OpenVPNConfig configures paths and network defaults for the managed OpenVPN
// server instance and client profile exports.
type OpenVPNConfig struct {
	InstanceName     string `yaml:"instance_name"`
	PublicHost       string `yaml:"public_host"`
	Port             int    `yaml:"port"`
	Proto            string `yaml:"proto"`
	ServerNetwork    string `yaml:"server_network"`
	ServerConfPath   string `yaml:"server_conf_path"`
	AuthScriptPath   string `yaml:"auth_script_path"`
	ManagementSocket string `yaml:"management_socket"`
	StatusPath       string `yaml:"status_path"`
	LogPath          string `yaml:"log_path"`
	ExportDir        string `yaml:"export_dir"`
	// WrapperPath is reserved for host-side wrapper script integration.
	WrapperPath          string `yaml:"wrapper_path"`
	BackupRetentionCount int    `yaml:"backup_retention_count"`
}

// DefaultRemoteHost resolves the client-facing VPN hostname, falling back to
// the hostname parsed from baseURL and finally "vpn.example.com".
func (o OpenVPNConfig) DefaultRemoteHost(baseURL string) string {
	if strings.TrimSpace(o.PublicHost) != "" {
		return strings.TrimSpace(o.PublicHost)
	}
	if parsed, err := url.Parse(baseURL); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return "vpn.example.com"
}

// Default returns the baseline configuration for local development.
func Default() Config {
	return Config{
		Environment: "development",
		Server: ServerConfig{
			Host:              "0.0.0.0",
			Port:              3000,
			BaseURL:           "http://127.0.0.1:3000",
			TrustProxy:        false,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			ShutdownTimeout:   10 * time.Second,
		},
		Database: DatabaseConfig{
			Driver: DriverSQLite,
			SQLite: SQLiteConfig{
				Path:        "./data/app.db",
				BusyTimeout: 5 * time.Second,
			},
			MySQL: MySQLConfig{
				Host:            "127.0.0.1",
				Port:            3306,
				Name:            "openvpn_admin",
				User:            "openvpn_admin",
				Password:        "",
				TLS:             "false",
				MaxOpenConns:    25,
				MaxIdleConns:    10,
				ConnMaxLifetime: 15 * time.Minute,
				ConnectTimeout:  5 * time.Second,
				ReadTimeout:     10 * time.Second,
				WriteTimeout:    10 * time.Second,
			},
		},
		AuthCache: AuthCacheCfg{
			Enabled: true,
			Path:    "./data/auth-cache.db",
		},
		Security: SecurityConfig{
			SessionSecret:          "dev-insecure-session-secret-change-in-production",
			SessionCookieName:      "openvpn_admin.sid",
			SessionTTL:             12 * time.Hour,
			LoginRateLimitEnabled:  true,
			LoginRateLimitRPS:      2.0,
			LoginRateLimitBurst:    10,
			BootstrapAdminUsername: "admin",
			BootstrapAdminPassword: "admin123456",
		},
		OpenVPN: OpenVPNConfig{
			InstanceName:         "server",
			PublicHost:           "",
			Port:                 1194,
			Proto:                "udp",
			ServerNetwork:        "10.8.0.0 255.255.255.0",
			ServerConfPath:       "./data/server.conf",
			AuthScriptPath:       "/etc/openvpn/scripts/auth_verify",
			ManagementSocket:     "/run/openvpn/server-management.sock",
			StatusPath:           "/etc/openvpn/server/openvpn-status.log",
			LogPath:              "/etc/openvpn/server/openvpn.log",
			ExportDir:            "./data/exports",
			WrapperPath:          "/usr/local/bin/openvpn-admin-wrapper",
			BackupRetentionCount: 20,
		},
	}
}

// Load reads an optional YAML file at path, applies environment overrides via
// os.LookupEnv, and validates all resulting settings. If path is empty, only
// defaults and environment variables are used.
func Load(path string) (Config, error) {
	return LoadWithEnv(path, os.LookupEnv)
}

// LoadWithEnv loads configuration using a custom environment lookup function
// to keep unit tests hermetic.
func LoadWithEnv(path string, lookupEnv func(string) (string, bool)) (Config, error) {
	cfg := Default()

	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := decodeStrictYAML(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	if err := applyEnvOverrides(&cfg, lookupEnv); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeStrictYAML(raw []byte, dst *Config) error {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return err
	}
	if err := rejectExplicitNulls(&root, ""); err != nil {
		return err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	return dec.Decode(dst)
}

func rejectExplicitNulls(node *yaml.Node, keyPath string) error {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := rejectExplicitNulls(child, keyPath); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			nextPath := kNode.Value
			if keyPath != "" {
				nextPath = keyPath + "." + kNode.Value
			}
			if vNode.Kind == yaml.ScalarNode && vNode.Tag == "!!null" {
				return fmt.Errorf("explicit null value is forbidden at %q; omit optional keys instead", nextPath)
			}
			if err := rejectExplicitNulls(vNode, nextPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for idx, item := range node.Content {
			nextPath := fmt.Sprintf("%s[%d]", keyPath, idx)
			if item.Kind == yaml.ScalarNode && item.Tag == "!!null" {
				return fmt.Errorf("explicit null value is forbidden at %q", nextPath)
			}
			if err := rejectExplicitNulls(item, nextPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyEnvOverrides(cfg *Config, lookup func(string) (string, bool)) error {
	setStr := func(dst *string, keys ...string) {
		for _, k := range keys {
			if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
				*dst = strings.TrimSpace(v)
				return
			}
		}
	}
	setInt := func(dst *int, keys ...string) error {
		for _, k := range keys {
			if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil {
					return fmt.Errorf("invalid integer in %s=%q: %w", k, v, err)
				}
				*dst = n
				return nil
			}
		}
		return nil
	}
	setBool := func(dst *bool, keys ...string) error {
		for _, k := range keys {
			if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
				raw := strings.ToLower(strings.TrimSpace(v))
				switch raw {
				case "1", "true", "yes", "on":
					*dst = true
				case "0", "false", "no", "off":
					*dst = false
				default:
					n, err := strconv.Atoi(raw)
					if err != nil {
						return fmt.Errorf("invalid boolean in %s=%q", k, v)
					}
					*dst = n > 0
				}
				return nil
			}
		}
		return nil
	}

	setStr(&cfg.Environment, "APP_ENV", "ENV", "NODE_ENV")
	setStr(&cfg.Server.Host, "APP_HOST")
	if err := setInt(&cfg.Server.Port, "PORT", "APP_PORT"); err != nil {
		return err
	}
	setStr(&cfg.Server.BaseURL, "APP_BASE_URL")
	if err := setBool(&cfg.Server.TrustProxy, "TRUST_PROXY", "APP_TRUST_PROXY"); err != nil {
		return err
	}

	setStr(&cfg.Database.Driver, "DB_DRIVER")
	setStr(&cfg.Database.SQLite.Path, "APP_DB_PATH", "SQLITE_PATH")
	setStr(&cfg.Database.MySQL.DSN, "DB_DSN", "MYSQL_DSN")
	setStr(&cfg.Database.MySQL.Host, "MYSQL_HOST")
	if err := setInt(&cfg.Database.MySQL.Port, "MYSQL_PORT"); err != nil {
		return err
	}
	setStr(&cfg.Database.MySQL.Name, "MYSQL_DATABASE")
	setStr(&cfg.Database.MySQL.User, "MYSQL_USER")
	setStr(&cfg.Database.MySQL.Password, "MYSQL_PASSWORD")
	setStr(&cfg.Database.MySQL.TLS, "MYSQL_TLS")

	if err := setBool(&cfg.AuthCache.Enabled, "AUTH_CACHE_ENABLED"); err != nil {
		return err
	}
	setStr(&cfg.AuthCache.Path, "AUTH_CACHE_DB_PATH")

	setStr(&cfg.Security.SessionSecret, "SESSION_SECRET")
	setStr(&cfg.Security.SessionCookieName, "SESSION_COOKIE_NAME")
	setStr(&cfg.Security.BootstrapAdminUsername, "INIT_ADMIN_USERNAME")
	setStr(&cfg.Security.BootstrapAdminPassword, "INIT_ADMIN_PASSWORD")

	setStr(&cfg.OpenVPN.InstanceName, "OVPN_INSTANCE_NAME")
	setStr(&cfg.OpenVPN.PublicHost, "OVPN_PUBLIC_HOST", "DEFAULT_REMOTE_HOST")
	if err := setInt(&cfg.OpenVPN.Port, "OVPN_PORT"); err != nil {
		return err
	}
	setStr(&cfg.OpenVPN.Proto, "OVPN_PROTO")
	setStr(&cfg.OpenVPN.ServerNetwork, "OVPN_SERVER_NETWORK")
	setStr(&cfg.OpenVPN.ServerConfPath, "OVPN_SERVER_CONF_PATH")
	setStr(&cfg.OpenVPN.AuthScriptPath, "OVPN_AUTH_SCRIPT_PATH")
	setStr(&cfg.OpenVPN.ManagementSocket, "OVPN_MGMT_SOCKET")
	setStr(&cfg.OpenVPN.StatusPath, "OVPN_STATUS_PATH")
	setStr(&cfg.OpenVPN.LogPath, "OVPN_LOG_PATH")
	setStr(&cfg.OpenVPN.ExportDir, "EXPORT_DIR")
	setStr(&cfg.OpenVPN.WrapperPath, "APP_WRAPPER_PATH")
	if err := setInt(&cfg.OpenVPN.BackupRetentionCount, "BACKUP_RETENTION_COUNT"); err != nil {
		return err
	}

	return nil
}

// Validate checks structural invariants across all environments and enforces
// strict security requirements when Environment is "production".
func (c Config) Validate() error {
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be in 1..65535, got %d", c.Server.Port)
	}
	parsedURL, err := url.Parse(c.Server.BaseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return fmt.Errorf("server.base_url must be a valid http(s) URL, got %q", c.Server.BaseURL)
	}

	driver := strings.ToLower(strings.TrimSpace(c.Database.Driver))
	switch driver {
	case DriverSQLite:
		if strings.TrimSpace(c.Database.SQLite.Path) == "" {
			return errors.New("database.sqlite.path must not be empty when driver is sqlite")
		}
	case DriverMySQL:
		if strings.TrimSpace(c.Database.MySQL.DSN) == "" {
			if strings.TrimSpace(c.Database.MySQL.Host) == "" {
				return errors.New("database.mysql.host must not be empty when driver is mysql")
			}
			if c.Database.MySQL.Port < 1 || c.Database.MySQL.Port > 65535 {
				return fmt.Errorf("database.mysql.port must be in 1..65535, got %d", c.Database.MySQL.Port)
			}
			if strings.TrimSpace(c.Database.MySQL.Name) == "" {
				return errors.New("database.mysql.name must not be empty when driver is mysql")
			}
			if strings.TrimSpace(c.Database.MySQL.User) == "" {
				return errors.New("database.mysql.user must not be empty when driver is mysql")
			}
		}
		if c.Database.MySQL.MaxOpenConns < 1 {
			return errors.New("database.mysql.max_open_conns must be >= 1")
		}
	default:
		return fmt.Errorf("unsupported database.driver %q (expected %q or %q)", c.Database.Driver, DriverSQLite, DriverMySQL)
	}

	if c.AuthCache.Enabled && strings.TrimSpace(c.AuthCache.Path) == "" {
		return errors.New("auth_cache.path must not be empty when auth_cache.enabled is true")
	}
	if strings.TrimSpace(c.Security.SessionCookieName) == "" {
		return errors.New("security.session_cookie_name must not be empty")
	}
	if c.Security.SessionTTL <= 0 {
		return errors.New("security.session_ttl must be positive")
	}
	if c.OpenVPN.BackupRetentionCount < 1 {
		return errors.New("openvpn.backup_retention_count must be >= 1")
	}

	if strings.EqualFold(strings.TrimSpace(c.Environment), "production") {
		return c.ValidateProduction()
	}
	return nil
}

// ValidateProduction enforces production security posture checks (HTTPS base
// URL, strong non-placeholder session secret, non-default admin password, and
// reverse-proxy trust).
func (c Config) ValidateProduction() error {
	parsedURL, err := url.Parse(c.Server.BaseURL)
	if err != nil || parsedURL.Scheme != "https" {
		return errors.New("production requires server.base_url (APP_BASE_URL) to use https://")
	}

	secret := strings.TrimSpace(c.Security.SessionSecret)
	if len(secret) < 32 ||
		secret == "dev-insecure-session-secret-change-in-production" ||
		secret == "change-me-with-32-plus-random-bytes" {
		return errors.New("production requires a strong security.session_secret (SESSION_SECRET) of at least 32 characters")
	}

	adminPass := strings.TrimSpace(c.Security.BootstrapAdminPassword)
	if len(adminPass) < 8 || adminPass == "admin" || adminPass == "admin123456" || adminPass == "change-me-now" {
		return errors.New("production requires a non-default security.bootstrap_admin_password (INIT_ADMIN_PASSWORD) of at least 8 characters")
	}

	if !c.Server.TrustProxy {
		return errors.New("production requires server.trust_proxy (TRUST_PROXY) to be enabled behind TLS reverse proxy")
	}
	return nil
}
