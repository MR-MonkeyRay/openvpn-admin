// Copyright 2026 OpenVPN Admin Authors
// SPDX-License-Identifier: MIT

// Package version provides build-time and runtime version metadata for
// OpenVPN Admin binaries.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

// DefaultVersion is the fallback semantic version when linker flags are unset.
const DefaultVersion = "v0.2.0"

// Linker-overridable variables populated via -ldflags "-X ...".
var (
	version   = DefaultVersion
	gitCommit = "unknown"
	buildTime = "unknown"
)

// Info describes the semantic version, VCS revision, and Go toolchain metadata.
type Info struct {
	Version   string `json:"version"`
	GitCommit string `json:"gitCommit"`
	BuildTime string `json:"buildTime"`
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
}

// String formats i as a single-line human-readable version banner.
func (i Info) String() string {
	return fmt.Sprintf(
		"openvpn-admin %s (commit=%s, built=%s, go=%s, platform=%s)",
		i.Version,
		i.GitCommit,
		i.BuildTime,
		i.GoVersion,
		i.Platform,
	)
}

func normalizeVersion(raw, moduleVersion string) string {
	ver := strings.TrimSpace(raw)
	if ver == "" {
		if moduleVersion != "" &&
			!strings.Contains(moduleVersion, "(devel)") &&
			!strings.HasPrefix(moduleVersion, "v0.0.0-") &&
			!strings.Contains(moduleVersion, "+dirty") {
			ver = moduleVersion
		} else {
			ver = DefaultVersion
		}
	}
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	return ver
}

var cachedInfo = sync.OnceValue(func() Info {
	commit := gitCommit
	built := buildTime
	modVer := ""

	if bi, ok := debug.ReadBuildInfo(); ok {
		modVer = bi.Main.Version
		for _, setting := range bi.Settings {
			switch setting.Key {
			case "vcs.revision":
				if commit == "unknown" && setting.Value != "" {
					if len(setting.Value) > 12 {
						commit = setting.Value[:12]
					} else {
						commit = setting.Value
					}
				}
			case "vcs.time":
				if built == "unknown" && setting.Value != "" {
					built = setting.Value
				}
			}
		}
	}

	return Info{
		Version:   normalizeVersion(version, modVer),
		GitCommit: commit,
		BuildTime: built,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
})

// Current returns the cached build metadata, enriching VCS revision and
// timestamp from runtime build info when linker flags are not supplied.
func Current() Info {
	return cachedInfo()
}
