// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package openvpn parses, validates, diffs, and renders OpenVPN server and
// client configurations, and interacts with OpenVPN status files and Unix
// management sockets.
package openvpn

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

var keepalivePattern = regexp.MustCompile(`^[1-9][0-9]*\s+[1-9][0-9]*$`)

// ServerConfig represents the structured directives of an OpenVPN server.conf.
type ServerConfig struct {
	Local                string
	Port                 string
	Proto                string
	Dev                  string
	ServerNetwork        string
	Keepalive            string
	Auth                 string
	DataCiphers          string
	VerifyClientCert     string
	UsernameAsCommonName bool
	AuthUserPassVerify   string
	CCDPath              string
	ManagementSocket     string
	StatusPath           string
	LogPath              string
	CAPath               string
	CertPath             string
	KeyPath              string
	TLSMode              string
	TLSCryptPath         string
	TLSAuthPath          string
	PushRules            []string
	RawExtra             string
}

// ConfigForm holds the administrator-editable form projection of ServerConfig.
type ConfigForm struct {
	Version         string `json:"version"`
	BindAddress     string `json:"bindAddress"`
	Port            string `json:"port"`
	Protocol        string `json:"protocol"`
	Network         string `json:"network"`
	DNSServers      string `json:"dnsServers"`
	PushRoutes      string `json:"pushRoutes"`
	RedirectGateway bool   `json:"redirectGateway"`
	DataCiphers     string `json:"dataCiphers"`
	Cipher          string `json:"cipher,omitempty"`
	Auth            string `json:"auth"`
	CCDPath         string `json:"ccdPath"`
	LogPath         string `json:"logPath"`
	TLSMode         string `json:"tlsMode"`
	Keepalive       string `json:"keepalive"`
	RawExtra        string `json:"rawExtra"`
}

// DefaultServerConfig returns a container-ready baseline OpenVPN server
// configuration aligned with password-based authentication.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Local:                "0.0.0.0",
		Port:                 "1194",
		Proto:                "udp",
		Dev:                  "tun",
		ServerNetwork:        "10.8.0.0 255.255.255.0",
		Keepalive:            "10 120",
		Auth:                 "SHA256",
		DataCiphers:          "AES-256-GCM:AES-128-GCM",
		VerifyClientCert:     "none",
		UsernameAsCommonName: true,
		AuthUserPassVerify:   "/etc/openvpn/scripts/auth_verify via-file",
		CCDPath:              "/etc/openvpn/server/ccd",
		ManagementSocket:     "/run/openvpn/server-management.sock",
		StatusPath:           "/etc/openvpn/server/openvpn-status.log",
		LogPath:              "/etc/openvpn/server/openvpn.log",
		CAPath:               "/etc/openvpn/server/ca.crt",
		CertPath:             "/etc/openvpn/server/server.crt",
		KeyPath:              "/etc/openvpn/server/server.key",
		TLSMode:              "tls-crypt",
		TLSCryptPath:         "/etc/openvpn/server/tls-crypt.key",
		TLSAuthPath:          "/etc/openvpn/server/tls-auth.key",
		PushRules: []string{
			"redirect-gateway def1 bypass-dhcp",
			"dhcp-option DNS 1.1.1.1",
		},
	}
}

// ParseServerConfig parses an OpenVPN server.conf text into a structured
// ServerConfig while preserving unrecognized directives in RawExtra.
func ParseServerConfig(text string) ServerConfig {
	parsed := DefaultServerConfig()
	parsed.UsernameAsCommonName = false
	parsed.AuthUserPassVerify = ""
	parsed.PushRules = nil
	parsed.TLSMode = "none"

	var extra []string
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "push ") {
			rule := strings.Trim(strings.TrimSpace(line[len("push "):]), `"`)
			if rule != "" {
				parsed.PushRules = append(parsed.PushRules, rule)
			}
			continue
		}

		fields := strings.Fields(line)
		directive := fields[0]
		value := ""
		if len(fields) > 1 {
			value = strings.TrimSpace(line[len(directive):])
		}

		switch directive {
		case "local":
			parsed.Local = value
		case "port":
			parsed.Port = value
		case "proto":
			parsed.Proto = value
		case "dev":
			parsed.Dev = value
		case "server":
			parsed.ServerNetwork = value
		case "keepalive":
			parsed.Keepalive = value
		case "auth":
			parsed.Auth = value
		case "data-ciphers":
			parsed.DataCiphers = value
		case "verify-client-cert":
			parsed.VerifyClientCert = value
		case "username-as-common-name":
			parsed.UsernameAsCommonName = true
		case "auth-user-pass-verify":
			parsed.AuthUserPassVerify = value
		case "client-config-dir":
			parsed.CCDPath = value
		case "management":
			parsed.ManagementSocket = strings.TrimSuffix(value, " unix")
		case "status":
			parsed.StatusPath = value
		case "log", "log-append":
			parsed.LogPath = value
		case "ca":
			parsed.CAPath = value
		case "cert":
			parsed.CertPath = value
		case "key":
			parsed.KeyPath = value
		case "tls-crypt":
			parsed.TLSMode = "tls-crypt"
			if value != "" {
				parsed.TLSCryptPath = value
			}
		case "tls-auth":
			parsed.TLSMode = "tls-auth"
			parts := strings.Fields(value)
			if len(parts) > 0 {
				parsed.TLSAuthPath = parts[0]
			}
		case "script-security", "topology":
			// Canonical directives emitted automatically by BuildServerConfig.
		default:
			extra = append(extra, line)
		}
	}

	parsed.RawExtra = strings.Join(extra, "\n")
	return parsed
}

// ToForm converts a parsed ServerConfig into a UI/API ConfigForm.
func (c ServerConfig) ToForm(versionLabel string) ConfigForm {
	var dns []string
	var routes []string
	redirect := false

	for _, rule := range c.PushRules {
		switch {
		case strings.HasPrefix(rule, "dhcp-option DNS "):
			dns = append(dns, strings.TrimSpace(strings.TrimPrefix(rule, "dhcp-option DNS ")))
		case strings.HasPrefix(rule, "route "):
			routes = append(routes, strings.TrimSpace(strings.TrimPrefix(rule, "route ")))
		case strings.HasPrefix(rule, "redirect-gateway"):
			redirect = true
		}
	}

	if versionLabel == "" {
		versionLabel = "bootstrap"
	}
	return ConfigForm{
		Version:         versionLabel,
		BindAddress:     defaultIfEmpty(c.Local, "0.0.0.0"),
		Port:            defaultIfEmpty(c.Port, "1194"),
		Protocol:        defaultIfEmpty(c.Proto, "udp"),
		Network:         defaultIfEmpty(c.ServerNetwork, "10.8.0.0 255.255.255.0"),
		DNSServers:      strings.Join(dns, ","),
		PushRoutes:      strings.Join(routes, ","),
		RedirectGateway: redirect,
		DataCiphers:     defaultIfEmpty(c.DataCiphers, "AES-256-GCM:AES-128-GCM"),
		Cipher:          defaultIfEmpty(c.DataCiphers, "AES-256-GCM:AES-128-GCM"),
		Auth:            defaultIfEmpty(c.Auth, "SHA256"),
		CCDPath:         defaultIfEmpty(c.CCDPath, "/etc/openvpn/server/ccd"),
		LogPath:         defaultIfEmpty(c.LogPath, "/etc/openvpn/server/openvpn.log"),
		TLSMode:         defaultIfEmpty(c.TLSMode, "tls-crypt"),
		Keepalive:       defaultIfEmpty(c.Keepalive, "10 120"),
		RawExtra:        c.RawExtra,
	}
}

// ValidateForm verifies that user-supplied OpenVPN configuration fields are
// syntactically valid and free of directive injection hazards.
func ValidateForm(form ConfigForm) error {
	bind := defaultIfEmpty(form.BindAddress, "0.0.0.0")
	if net.ParseIP(bind) == nil {
		return fmt.Errorf("%w: bindAddress %q must be a valid IP address", model.ErrValidation, bind)
	}

	portStr := defaultIfEmpty(form.Port, "1194")
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: port %q must be between 1 and 65535", model.ErrValidation, portStr)
	}

	proto := defaultIfEmpty(form.Protocol, "udp")
	switch proto {
	case "udp", "tcp", "tcp-server", "udp6", "tcp6-server":
	default:
		return fmt.Errorf("%w: unsupported protocol %q", model.ErrValidation, proto)
	}

	netVal := defaultIfEmpty(form.Network, "10.8.0.0 255.255.255.0")
	if err := validateNetworkPair(netVal); err != nil {
		return fmt.Errorf("%w: network %q: %v", model.ErrValidation, netVal, err)
	}

	for _, dns := range splitCSV(form.DNSServers) {
		if net.ParseIP(dns) == nil {
			return fmt.Errorf("%w: invalid DNS IP %q", model.ErrValidation, dns)
		}
	}
	for _, rt := range splitCSV(form.PushRoutes) {
		if err := validateNetworkPair(rt); err != nil {
			return fmt.Errorf("%w: invalid push route %q: %v", model.ErrValidation, rt, err)
		}
	}

	keep := defaultIfEmpty(form.Keepalive, "10 120")
	if !keepalivePattern.MatchString(keep) {
		return fmt.Errorf("%w: keepalive %q must be two positive integers", model.ErrValidation, keep)
	}

	tlsMode := defaultIfEmpty(form.TLSMode, "tls-crypt")
	if tlsMode != "tls-crypt" && tlsMode != "tls-auth" && tlsMode != "none" {
		return fmt.Errorf("%w: unsupported tlsMode %q", model.ErrValidation, tlsMode)
	}

	// Guard against execution hook overrides inside rawExtra.
	forbiddenHooks := map[string]bool{
		"up": true, "down": true, "client-connect": true, "client-disconnect": true,
		"learn-address": true, "auth-user-pass-verify": true, "tls-verify": true,
		"ipchange": true, "route-up": true, "route-pre-down": true, "plugin": true,
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(form.RawExtra, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		directive := strings.ToLower(strings.Fields(line)[0])
		if forbiddenHooks[directive] {
			return fmt.Errorf("%w: directive %q is not permitted in rawExtra", model.ErrValidation, directive)
		}
	}
	return nil
}

// FormToServerConfig merges form fields onto base to construct a candidate
// ServerConfig ready for rendering.
func FormToServerConfig(form ConfigForm, base ServerConfig) ServerConfig {
	out := base
	out.Local = defaultIfEmpty(form.BindAddress, "0.0.0.0")
	out.Port = defaultIfEmpty(form.Port, "1194")
	out.Proto = defaultIfEmpty(form.Protocol, "udp")
	out.Dev = defaultIfEmpty(out.Dev, "tun")
	out.ServerNetwork = defaultIfEmpty(form.Network, "10.8.0.0 255.255.255.0")
	out.Keepalive = defaultIfEmpty(form.Keepalive, "10 120")
	out.Auth = defaultIfEmpty(form.Auth, "SHA256")
	ciphers := strings.TrimSpace(form.DataCiphers)
	if ciphers == "" {
		ciphers = strings.TrimSpace(form.Cipher)
	}
	out.DataCiphers = defaultIfEmpty(ciphers, "AES-256-GCM:AES-128-GCM")
	out.VerifyClientCert = "none"
	out.UsernameAsCommonName = true
	if strings.TrimSpace(out.AuthUserPassVerify) == "" {
		out.AuthUserPassVerify = "/etc/openvpn/scripts/auth_verify via-file"
	}
	out.CCDPath = defaultIfEmpty(form.CCDPath, "/etc/openvpn/server/ccd")
	out.LogPath = defaultIfEmpty(form.LogPath, "/etc/openvpn/server/openvpn.log")
	out.TLSMode = defaultIfEmpty(form.TLSMode, "tls-crypt")
	out.RawExtra = strings.TrimSpace(form.RawExtra)

	var rules []string
	if form.RedirectGateway {
		rules = append(rules, "redirect-gateway def1 bypass-dhcp")
	}
	for _, rt := range splitCSV(form.PushRoutes) {
		rules = append(rules, "route "+rt)
	}
	for _, dns := range splitCSV(form.DNSServers) {
		rules = append(rules, "dhcp-option DNS "+dns)
	}
	out.PushRules = rules
	return out
}

// BuildServerConfig renders c into a canonical OpenVPN server.conf document.
func BuildServerConfig(c ServerConfig) string {
	lines := []string{
		"# Managed by OpenVPN Admin",
		"local " + defaultIfEmpty(c.Local, "0.0.0.0"),
		"port " + defaultIfEmpty(c.Port, "1194"),
		"proto " + defaultIfEmpty(c.Proto, "udp"),
		"dev " + defaultIfEmpty(c.Dev, "tun"),
		"topology subnet",
		"server " + defaultIfEmpty(c.ServerNetwork, "10.8.0.0 255.255.255.0"),
		"keepalive " + defaultIfEmpty(c.Keepalive, "10 120"),
		"auth " + defaultIfEmpty(c.Auth, "SHA256"),
		"data-ciphers " + defaultIfEmpty(c.DataCiphers, "AES-256-GCM:AES-128-GCM"),
		"script-security 2",
		"verify-client-cert " + defaultIfEmpty(c.VerifyClientCert, "none"),
		"auth-user-pass-verify " + defaultIfEmpty(c.AuthUserPassVerify, "/etc/openvpn/scripts/auth_verify via-file"),
		"client-config-dir " + defaultIfEmpty(c.CCDPath, "/etc/openvpn/server/ccd"),
		"management " + defaultIfEmpty(c.ManagementSocket, "/run/openvpn/server-management.sock") + " unix",
		"status " + defaultIfEmpty(c.StatusPath, "/etc/openvpn/server/openvpn-status.log"),
		"log-append " + defaultIfEmpty(c.LogPath, "/etc/openvpn/server/openvpn.log"),
		"ca " + defaultIfEmpty(c.CAPath, "/etc/openvpn/server/ca.crt"),
		"cert " + defaultIfEmpty(c.CertPath, "/etc/openvpn/server/server.crt"),
		"key " + defaultIfEmpty(c.KeyPath, "/etc/openvpn/server/server.key"),
	}

	if c.UsernameAsCommonName {
		lines = append(lines, "username-as-common-name")
	}
	for _, rule := range c.PushRules {
		lines = append(lines, fmt.Sprintf(`push "%s"`, rule))
	}

	switch c.TLSMode {
	case "tls-auth":
		lines = append(lines, "tls-auth "+defaultIfEmpty(c.TLSAuthPath, "/etc/openvpn/server/tls-auth.key")+" 0")
	case "tls-crypt":
		lines = append(lines, "tls-crypt "+defaultIfEmpty(c.TLSCryptPath, "/etc/openvpn/server/tls-crypt.key"))
	}

	if trimmed := strings.TrimSpace(c.RawExtra); trimmed != "" {
		lines = append(lines, trimmed)
	}
	return strings.Join(lines, "\n")
}

// DiffText computes an LCS line-level diff between beforeText and afterText
// using "  ", "- ", and "+ " prefixes.
func DiffText(beforeText, afterText string) string {
	a := splitLines(beforeText)
	b := splitLines(afterText)

	m, n := len(a), len(b)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var out []string
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			out = append(out, "  "+a[i])
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, "- "+a[i])
			i++
		} else {
			out = append(out, "+ "+b[j])
			j++
		}
	}
	for ; i < m; i++ {
		out = append(out, "- "+a[i])
	}
	for ; j < n; j++ {
		out = append(out, "+ "+b[j])
	}
	return strings.Join(out, "\n")
}

// SummarizeDiff produces a concise single-line summary of changed diff lines.
func SummarizeDiff(diff string) string {
	var changes []string
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+ ") || strings.HasPrefix(line, "- ") {
			changes = append(changes, line)
			if len(changes) == 4 {
				break
			}
		}
	}
	if len(changes) == 0 {
		return "No material changes"
	}
	return strings.Join(changes, " | ")
}

func validateNetworkPair(pair string) error {
	parts := strings.Fields(pair)
	if len(parts) != 2 {
		return errors.New("expected '<network_ip> <netmask>'")
	}
	ip := net.ParseIP(parts[0])
	mask := net.ParseIP(parts[1])
	if ip == nil || ip.To4() == nil || mask == nil || mask.To4() == nil {
		return errors.New("network and netmask must be valid IPv4 addresses")
	}
	return nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitLines(s string) []string {
	trimmed := strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func defaultIfEmpty(val, fallback string) string {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		return trimmed
	}
	return fallback
}
