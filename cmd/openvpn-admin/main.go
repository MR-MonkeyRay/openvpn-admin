// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// The openvpn-admin command runs the OpenVPN Admin Web console and REST API
// server, and provides version, preflight, migration, and healthcheck modes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/MR-MonkeyRay/openvpn-admin/internal/authcache"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/config"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/handler"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/service"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/store"
	"github.com/MR-MonkeyRay/openvpn-admin/internal/version"
)

func defaultConfigPath() string {
	candidates := []string{
		"/etc/openvpn-admin/config.yaml",
		"deployments/configs/config.yaml",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func openStore(cfg config.Config) (store.Store, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Database.Driver)) {
	case config.DriverSQLite:
		return store.NewSQLite(cfg.Database.SQLite.Path, cfg.Database.SQLite.BusyTimeout)
	case config.DriverMySQL:
		return store.NewMySQL(
			cfg.Database.MySQL.FormatDSN(),
			cfg.Database.MySQL.MaxOpenConns,
			cfg.Database.MySQL.MaxIdleConns,
			cfg.Database.MySQL.ConnMaxLifetime,
		)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", cfg.Database.Driver)
	}
}

func runHealthcheck(ctx context.Context, urlStr string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request %q: %w", urlStr, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return fmt.Errorf("decode healthcheck response: %w", err)
	}
	if payload.Status != "ok" {
		return fmt.Errorf("unexpected health status %q", payload.Status)
	}
	return nil
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("openvpn-admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath(), "Optional path to YAML configuration file")
	showVersion := fs.Bool("version", false, "Print version metadata and exit")
	preflightOnly := fs.Bool("preflight", false, "Validate runtime configuration and exit")
	healthcheckOnly := fs.Bool("healthcheck", false, "Probe local /healthz endpoint and exit")
	healthcheckURL := fs.String("healthcheck-url", "", "Override target URL for -healthcheck")
	migrateOnly := fs.Bool("migrate-only", false, "Run database migrations and bootstrap, then exit")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	if *showVersion {
		_, err := fmt.Fprintln(stdout, version.Current().String())
		return err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	if *preflightOnly {
		_, err := fmt.Fprintln(stdout, "preflight ok")
		return err
	}

	if *healthcheckOnly {
		target := strings.TrimSpace(*healthcheckURL)
		if target == "" {
			target = os.Getenv("HEALTHCHECK_URL")
		}
		if target == "" {
			target = fmt.Sprintf("http://127.0.0.1:%d/healthz", cfg.Server.Port)
		}
		if err := runHealthcheck(ctx, target); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, "healthcheck ok")
		return err
	}

	st, err := openStore(cfg)
	if err != nil {
		return fmt.Errorf("initialize store: %w", err)
	}
	defer st.Close()

	pingCtx, pingCancel := context.WithTimeout(ctx, 8*time.Second)
	if err := st.Ping(pingCtx); err != nil {
		pingCancel()
		return fmt.Errorf("database ping (%s): %w", st.Dialect(), err)
	}
	pingCancel()

	var cacheWriter *authcache.SnapshotWriter
	if cfg.AuthCache.Enabled {
		cacheWriter, err = authcache.OpenSnapshotWriter(cfg.AuthCache.Path)
		if err != nil {
			return fmt.Errorf("initialize auth-cache snapshot: %w", err)
		}
		defer cacheWriter.Close()
	}

	svc := service.New(cfg, st, cacheWriter)
	if err := svc.Bootstrap(ctx); err != nil {
		return fmt.Errorf("bootstrap service: %w", err)
	}
	if *migrateOnly {
		_, err := fmt.Fprintln(stdout, "migration and bootstrap completed")
		return err
	}

	h, err := handler.New(cfg, svc)
	if err != nil {
		return fmt.Errorf("initialize http handler: %w", err)
	}

	srv := &http.Server{
		Addr:              cfg.Server.ListenAddr(),
		Handler:           h.Routes(),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
	}

	errCh := make(chan error, 1)
	verInfo := version.Current()
	go func() {
		log.Printf(
			"[openvpn-admin] version=%s commit=%s db=%s listening on %s",
			verInfo.Version,
			verInfo.GitCommit,
			st.Dialect(),
			cfg.Server.ListenAddr(),
		)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", serveErr)
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		log.Println("[openvpn-admin] shutting down gracefully...")
		shutCtx, shutCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer shutCancel()
		return srv.Shutdown(shutCtx)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		log.Fatalf("[openvpn-admin] %v", err)
	}
}
