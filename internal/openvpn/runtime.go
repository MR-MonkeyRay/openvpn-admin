// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/model"
)

// ParseStatusLog parses OpenVPN status output (supporting status-version 1, 2,
// and 3 formats) into active VPNSession entries.
func ParseStatusLog(text string) []model.VPNSession {
	var sessions []model.VPNSession
	inV1ClientTable := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Status v2 (comma-separated) or v3 (tab-separated) CLIENT_LIST rows.
		if strings.HasPrefix(line, "CLIENT_LIST\t") || strings.HasPrefix(line, "CLIENT_LIST,") {
			sep := ","
			if strings.HasPrefix(line, "CLIENT_LIST\t") {
				sep = "\t"
			}
			cols := strings.Split(line, sep)
			// Format: CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,...
			if len(cols) >= 8 {
				cn := strings.TrimSpace(cols[1])
				realAddr := strings.TrimSpace(cols[2])
				virtAddr := strings.TrimSpace(cols[3])
				bytesIn, _ := strconv.ParseUint(strings.TrimSpace(cols[5]), 10, 64)
				bytesOut, _ := strconv.ParseUint(strings.TrimSpace(cols[6]), 10, 64)
				connectedAt := parseStatusTimestamp(cols, 7, 8)
				username := cn
				if len(cols) >= 10 && strings.TrimSpace(cols[9]) != "" && cols[9] != "UNDEF" {
					username = strings.TrimSpace(cols[9])
				}
				sessions = append(sessions, model.VPNSession{
					Username:       username,
					CommonName:     cn,
					RemoteAddress:  realAddr,
					VirtualAddress: virtAddr,
					BytesIn:        bytesIn,
					BytesOut:       bytesOut,
					ConnectedAt:    connectedAt,
				})
			}
			continue
		}

		// Status v1 section state machine.
		switch {
		case line == "Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since":
			inV1ClientTable = true
			continue
		case line == "ROUTING TABLE" || line == "GLOBAL STATS" || line == "END":
			inV1ClientTable = false
			continue
		}

		if inV1ClientTable {
			cols := strings.Split(line, ",")
			if len(cols) >= 5 {
				cn := strings.TrimSpace(cols[0])
				bytesIn, _ := strconv.ParseUint(strings.TrimSpace(cols[2]), 10, 64)
				bytesOut, _ := strconv.ParseUint(strings.TrimSpace(cols[3]), 10, 64)
				connectedAt := parseTimeString(strings.TrimSpace(cols[4]))
				sessions = append(sessions, model.VPNSession{
					Username:      cn,
					CommonName:    cn,
					RemoteAddress: strings.TrimSpace(cols[1]),
					BytesIn:       bytesIn,
					BytesOut:      bytesOut,
					ConnectedAt:   connectedAt,
				})
			}
		}
	}
	return sessions
}

// QuerySessions inspects the OpenVPN Unix management socket first and falls
// back to reading statusPath when the socket is unreachable. The second return
// value reports the observed daemon state ("running" or "standby").
func QuerySessions(ctx context.Context, mgmtSocket, statusPath string) ([]model.VPNSession, string) {
	if strings.TrimSpace(mgmtSocket) != "" {
		if out, err := execManagementCmd(ctx, mgmtSocket, "status 2"); err == nil {
			return ParseStatusLog(out), "running"
		}
	}
	if strings.TrimSpace(statusPath) != "" {
		if raw, err := os.ReadFile(statusPath); err == nil {
			return ParseStatusLog(string(raw)), "running"
		}
	}
	return nil, "standby"
}

// DisconnectClient sends a "kill <commonName>" command over the OpenVPN Unix
// management socket and reports whether OpenVPN confirmed termination. When
// mgmtSocket is empty, missing on disk, or reports no matching session, it
// returns (false, nil).
func DisconnectClient(ctx context.Context, mgmtSocket, commonName string) (bool, error) {
	cleanCN := sanitizeManagementToken(commonName)
	if cleanCN == "" {
		return false, errors.New("common name must not be empty")
	}
	if strings.TrimSpace(mgmtSocket) == "" {
		return false, nil
	}
	if _, err := os.Stat(mgmtSocket); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat management socket: %w", err)
	}
	out, err := execManagementCmd(ctx, mgmtSocket, "kill "+cleanCN)
	if err != nil {
		return false, err
	}
	return strings.Contains(out, "SUCCESS:"), nil
}

func execManagementCmd(ctx context.Context, socketPath, command string) (string, error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return "", fmt.Errorf("dial management socket %q: %w", socketPath, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	reader := bufio.NewReader(conn)
	// Drain optional initial ">INFO:OpenVPN Management Interface" banner if ready.
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, _ = reader.ReadString('\n')
	_ = conn.SetDeadline(deadline)

	if _, err := fmt.Fprintf(conn, "%s\nquit\n", command); err != nil {
		return "", fmt.Errorf("write management command: %w", err)
	}

	var lines []string
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(line, "\r\n")
			lines = append(lines, trimmed)
			if trimmed == "END" || strings.HasPrefix(trimmed, "SUCCESS:") || strings.HasPrefix(trimmed, "ERROR:") {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return strings.Join(lines, "\n"), nil
}

func sanitizeManagementToken(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '@' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseStatusTimestamp(cols []string, strIdx, epochIdx int) time.Time {
	if len(cols) > epochIdx {
		if sec, err := strconv.ParseInt(strings.TrimSpace(cols[epochIdx]), 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC()
		}
	}
	if len(cols) > strIdx {
		return parseTimeString(strings.TrimSpace(cols[strIdx]))
	}
	return time.Time{}
}

func parseTimeString(raw string) time.Time {
	layouts := []string{
		"2006-01-02 15:04:05",
		time.ANSIC,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
