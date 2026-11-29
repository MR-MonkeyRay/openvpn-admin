// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package web embeds and renders the HTML5 server-side templates and static
// CSS/JS assets for the OpenVPN Admin Web console.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

//go:embed static/* templates/*.html
var embeddedAssets embed.FS

// Flash represents a transient user-facing notification banner.
type Flash struct {
	Type    string
	Message string
}

// Renderer compiles and executes embedded HTML templates safely.
type Renderer struct {
	pages map[string]*template.Template
}

// NewRenderer parses all embedded page templates paired with the shared layout.
func NewRenderer() (*Renderer, error) {
	funcs := template.FuncMap{
		"fmtTime":      formatDisplayTime,
		"fmtTimePtr":   formatDisplayTimePtr,
		"fmtTimeInput": formatInputTimePtr,
		"statusTone":   statusTone,
		"bytesHuman":   formatBytes,
	}

	pageNames := []string{
		"login.html",
		"dashboard.html",
		"config.html",
		"users.html",
		"audit.html",
		"me_profile.html",
	}

	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		tmpl, err := template.New("layout.html").Funcs(funcs).ParseFS(
			embeddedAssets,
			"templates/layout.html",
			"templates/"+name,
		)
		if err != nil {
			return nil, fmt.Errorf("parse template %q: %w", name, err)
		}
		pages[name] = tmpl
	}
	return &Renderer{pages: pages}, nil
}

// Render executes the named page template into a buffer before writing to w so
// template errors never emit partial HTML responses.
func (r *Renderer) Render(w http.ResponseWriter, status int, page string, data any) error {
	tmpl, ok := r.pages[page]
	if !ok {
		return fmt.Errorf("unknown template %q", page)
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		return fmt.Errorf("execute template %q: %w", page, err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

// StaticHandler returns an http.Handler serving embedded CSS and JS assets.
func StaticHandler() (http.Handler, error) {
	sub, err := fs.Sub(embeddedAssets, "static")
	if err != nil {
		return nil, fmt.Errorf("open embedded static fs: %w", err)
	}
	return http.FileServer(http.FS(sub)), nil
}

func formatDisplayTime(t time.Time) string {
	if t.IsZero() {
		return "--"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func formatDisplayTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "--"
	}
	return formatDisplayTime(*t)
}

func formatInputTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04")
}

func statusTone(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active", "enabled", "healthy", "running", "up", "ok", "connected", "applied", "https":
		return "is-up"
	case "warning", "pending", "expiring", "degraded", "standby", "draft", "http":
		return "is-warning"
	case "disabled", "deleted", "failed", "error", "down", "disconnected":
		return "is-danger"
	default:
		return "is-muted"
	}
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
