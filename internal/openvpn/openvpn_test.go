// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package openvpn

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndBuildServerConfig(t *testing.T) {
	raw := strings.Join([]string{
		"local 127.0.0.1",
		"port 443",
		"proto tcp-server",
		"server 10.9.0.0 255.255.255.0",
		"keepalive 20 60",
		"auth SHA512",
		"data-ciphers AES-256-GCM",
		"verify-client-cert none",
		"username-as-common-name",
		"auth-user-pass-verify /etc/openvpn/scripts/auth_verify via-file",
		"management /run/openvpn/server-management.sock unix",
		`push "redirect-gateway def1 bypass-dhcp"`,
		`push "dhcp-option DNS 9.9.9.9"`,
		`push "route 10.20.0.0 255.255.0.0"`,
		"tls-auth /etc/openvpn/server/tls-auth.key 0",
		"explicit-exit-notify 1",
	}, "\n")

	parsed := ParseServerConfig(raw)
	if parsed.Port != "443" || parsed.Proto != "tcp-server" || parsed.TLSMode != "tls-auth" {
		t.Fatalf("ParseServerConfig() unexpected result: %+v", parsed)
	}
	if parsed.RawExtra != "explicit-exit-notify 1" {
		t.Errorf("RawExtra = %q, want 'explicit-exit-notify 1'", parsed.RawExtra)
	}

	form := parsed.ToForm("v2")
	if err := ValidateForm(form); err != nil {
		t.Fatalf("ValidateForm() unexpected error: %v", err)
	}

	rebuilt := BuildServerConfig(FormToServerConfig(form, parsed))
	if !strings.Contains(rebuilt, "tls-auth /etc/openvpn/server/tls-auth.key 0") {
		t.Errorf("BuildServerConfig() missing tls-auth line:\n%s", rebuilt)
	}
	if !strings.Contains(rebuilt, `push "route 10.20.0.0 255.255.0.0"`) {
		t.Errorf("BuildServerConfig() missing route push:\n%s", rebuilt)
	}
}

func TestValidateFormRejectsHookInjection(t *testing.T) {
	form := DefaultServerConfig().ToForm("v1")
	form.RawExtra = "client-connect /tmp/evil.sh"
	if err := ValidateForm(form); err == nil {
		t.Error("ValidateForm() accepted forbidden client-connect hook in rawExtra")
	}
}

func TestDiffTextAndClientBundles(t *testing.T) {
	diff := DiffText("port 1194\nproto udp\nkeepalive 10 120", "port 443\nproto tcp-server\nkeepalive 10 120")
	if !strings.Contains(diff, "- port 1194") || !strings.Contains(diff, "+ port 443") || !strings.Contains(diff, "  keepalive 10 120") {
		t.Errorf("DiffText() unexpected output:\n%s", diff)
	}

	srv := DefaultServerConfig()
	srv.Proto = "tcp-server"
	params := ClientProfileParams{
		Username:   "alice",
		RemoteHost: "vpn.example.com",
		Server:     srv,
		CACertPEM:  "-----BEGIN CERTIFICATE-----\nCA_DATA\n-----END CERTIFICATE-----",
		TLSKeyPEM:  "-----BEGIN OpenVPN Static key V1-----\nTLS_DATA\n-----END OpenVPN Static key V1-----",
	}
	ovpn := BuildClientOVPN(params)
	if !strings.Contains(ovpn, "proto tcp-client") || !strings.Contains(ovpn, "<ca>") || !strings.Contains(ovpn, "<tls-crypt>") {
		t.Errorf("BuildClientOVPN() missing expected directives:\n%s", ovpn)
	}

	zipBytes, err := BuildClientZip(params)
	if err != nil {
		t.Fatalf("BuildClientZip() error: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("zip.NewReader() error: %v", err)
	}
	foundOVPN := false
	for _, f := range zr.File {
		if f.Name == "alice.ovpn" {
			foundOVPN = true
		}
	}
	if !foundOVPN {
		t.Error("BuildClientZip() archive missing alice.ovpn")
	}
}

func TestManagementSocketQueryAndDisconnect(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "mgmt.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix) error: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = fmt.Fprintln(c, ">INFO:OpenVPN Management Interface Version 5")
				scanner := bufio.NewScanner(c)
				for scanner.Scan() {
					cmd := scanner.Text()
					switch {
					case cmd == "status 2":
						_, _ = fmt.Fprintln(c, "TITLE,OpenVPN 2.6")
						_, _ = fmt.Fprintln(c, "CLIENT_LIST,alice,203.0.113.8:54122,10.8.0.2,,1024,2048,2026-11-29 10:00:00,1795946400,alice,0,0,AES-256-GCM")
						_, _ = fmt.Fprintln(c, "END")
					case strings.HasPrefix(cmd, "kill "):
						_, _ = fmt.Fprintln(c, "SUCCESS: common name 'alice' found, 1 client(s) killed")
					case cmd == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	ctx := context.Background()
	sessions, state := QuerySessions(ctx, sockPath, "")
	if state != "running" || len(sessions) != 1 || sessions[0].Username != "alice" {
		t.Fatalf("QuerySessions() = (%+v, %q), want 1 running session for alice", sessions, state)
	}

	killed, err := DisconnectClient(ctx, sockPath, "alice")
	if err != nil || !killed {
		t.Errorf("DisconnectClient() = (%v, %v), want (true, nil)", killed, err)
	}
}
