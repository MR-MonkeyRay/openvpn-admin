// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// The openvpn-auth-verify command implements the OpenVPN auth-user-pass-verify
// (via-file) external authenticator, validating client credentials against
// either a read-only SQLite auth-cache.db snapshot or a MySQL 5.7+ database.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/version"
)

// Process exit codes: OpenVPN auth-user-pass-verify outcomes (0, 1) and BSD
// sysexits.h diagnostic codes (64, 70).
const (
	exitSuccess  = 0
	exitRejected = 1
	exitUsage    = 64
	exitSoftware = 70
)

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-auth-verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	showVersion := fs.Bool("version", false, "Print version metadata and exit")
	driver := fs.String("driver", envOrDefault("AUTH_DB_DRIVER", config.DriverSQLite), "Auth store driver (sqlite or mysql)")
	cachePath := fs.String("cache-path", envOrDefault("AUTH_CACHE_DB_PATH", "/var/lib/openvpn-admin/auth-cache.db"), "Path to read-only SQLite auth-cache.db")
	mysqlDSN := fs.String("mysql-dsn", envOrDefault("AUTH_MYSQL_DSN", os.Getenv("DB_DSN")), "MySQL 5.7+ DSN when -driver=mysql")
	if err := fs.Parse(args); err != nil {
		_, _ = fmt.Fprintf(stderr, "openvpn-auth-verify: invalid flags: %v\n", err)
		return exitUsage
	}

	if *showVersion {
		_, _ = fmt.Fprintln(stdout, version.Current().String())
		return exitSuccess
	}

	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: openvpn-auth-verify [flags] <credentials_file>")
		return exitUsage
	}
	credFile := fs.Arg(0)

	verifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var (
		res authcache.VerifyResult
		err error
	)
	switch strings.ToLower(strings.TrimSpace(*driver)) {
	case config.DriverSQLite:
		res, err = authcache.VerifySQLiteFile(verifyCtx, *cachePath, credFile, time.Now().UTC())
	case config.DriverMySQL:
		if strings.TrimSpace(*mysqlDSN) == "" {
			_, _ = fmt.Fprintln(stderr, "openvpn-auth-verify: -mysql-dsn (or AUTH_MYSQL_DSN) is required when -driver=mysql")
			return exitUsage
		}
		res, err = authcache.VerifyMySQLFile(verifyCtx, *mysqlDSN, credFile, time.Now().UTC())
	default:
		_, _ = fmt.Fprintf(stderr, "openvpn-auth-verify: unsupported driver %q\n", *driver)
		return exitUsage
	}

	if err != nil {
		// Never print sensitive file contents or passwords in error logs.
		_, _ = fmt.Fprintf(stderr, "openvpn-auth-verify: internal verification error: %v\n", err)
		return exitSoftware
	}
	if !res.OK {
		return exitRejected
	}
	return exitSuccess
}

func main() {
	os.Exit(execute(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
