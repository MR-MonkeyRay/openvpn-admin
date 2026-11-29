// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

func TestNormalizeVersion(t *testing.T) {
	tests := []struct {
		name          string
		raw           string
		moduleVersion string
		want          string
	}{
		{
			name:          "explicit v prefix",
			raw:           "v1.2.3",
			moduleVersion: "(devel)",
			want:          "v1.2.3",
		},
		{
			name:          "bare semver adds v prefix",
			raw:           "0.2.0",
			moduleVersion: "",
			want:          "v0.2.0",
		},
		{
			name:          "falls back to clean module version",
			raw:           "",
			moduleVersion: "v0.3.1",
			want:          "v0.3.1",
		},
		{
			name:          "falls back to default on devel module",
			raw:           "  ",
			moduleVersion: "(devel)",
			want:          DefaultVersion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeVersion(tc.raw, tc.moduleVersion); got != tc.want {
				t.Errorf("normalizeVersion(%q, %q) = %q, want %q", tc.raw, tc.moduleVersion, got, tc.want)
			}
		})
	}
}

func TestCurrent(t *testing.T) {
	info := Current()
	if !strings.HasPrefix(info.Version, "v") {
		t.Errorf("Current().Version = %q, want prefix 'v'", info.Version)
	}
	if !strings.Contains(info.String(), info.Version) {
		t.Errorf("Current().String() = %q, missing version %q", info.String(), info.Version)
	}
}
