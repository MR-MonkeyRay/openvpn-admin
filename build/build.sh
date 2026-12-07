#!/bin/bash
#
# Copyright 2026 OpenVPN Admin Authors
# SPDX-License-Identifier: MIT
#
# Build script for compiling static binaries, packaging Linux amd64/arm64
# release tarballs, and building local container images.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly REPO_ROOT
readonly MODULE_PATH="github.com/MR-MonkeyRay/openvpn-admin"
readonly DEFAULT_IMAGE_PREFIX="ghcr.io/mr-monkeyray/openvpn-admin"

#######################################
# Writes a timestamped error message to STDERR.
# Globals:
#   None
# Arguments:
#   Error description strings.
#######################################
err() {
  echo "[$(date -u +'%Y-%m-%dT%H:%M:%SZ')] ERROR: $*" >&2
}

#######################################
# Resolves canonical vX.Y.Z semantic version from VERSION environment variable
# or the root VERSION file.
# Globals:
#   REPO_ROOT, VERSION
# Outputs:
#   Writes normalized vX.Y.Z string to STDOUT.
#######################################
resolve_version() {
  local raw="${VERSION:-}"
  if [[ -z "${raw}" && -f "${REPO_ROOT}/VERSION" ]]; then
    raw="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
  fi
  if [[ -z "${raw}" ]]; then
    err "VERSION file is missing or empty"
    return 1
  fi
  if [[ "${raw}" != v* ]]; then
    raw="v${raw}"
  fi
  echo "${raw}"
}

#######################################
# Resolves short 12-character Git commit SHA or falls back to "unknown".
# Globals:
#   REPO_ROOT, GIT_COMMIT
# Outputs:
#   Writes short commit hash to STDOUT.
#######################################
resolve_commit() {
  if [[ -n "${GIT_COMMIT:-}" ]]; then
    echo "${GIT_COMMIT}"
    return 0
  fi
  if git -C "${REPO_ROOT}" rev-parse --short=12 HEAD >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" rev-parse --short=12 HEAD
    return 0
  fi
  echo "unknown"
}

#######################################
# Compiles both openvpn-admin and openvpn-auth-verify static binaries for the
# requested target OS and architecture.
# Globals:
#   REPO_ROOT, MODULE_PATH
# Arguments:
#   $1: Target GOOS (defaults to host GOOS)
#   $2: Target GOARCH (defaults to host GOARCH)
#   $3: Output directory (defaults to ${REPO_ROOT}/bin)
#######################################
build_binaries() {
  local target_os="${1:-$(go env GOOS)}"
  local target_arch="${2:-$(go env GOARCH)}"
  local out_dir="${3:-${REPO_ROOT}/bin}"
  local ver
  local commit
  local build_time

  ver="$(resolve_version)"
  commit="$(resolve_commit)"
  build_time="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

  mkdir -p "${out_dir}"
  local ldflags="-s -w"
  ldflags+=" -X ${MODULE_PATH}/internal/version.version=${ver}"
  ldflags+=" -X ${MODULE_PATH}/internal/version.gitCommit=${commit}"
  ldflags+=" -X ${MODULE_PATH}/internal/version.buildTime=${build_time}"

  echo "[build] Compiling binaries (${target_os}/${target_arch}, version=${ver}, commit=${commit})..."
  (
    cd "${REPO_ROOT}"
    CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" \
      go build -trimpath -ldflags="${ldflags}" -o "${out_dir}/openvpn-admin" ./cmd/openvpn-admin
    CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" \
      go build -trimpath -ldflags="${ldflags}" -o "${out_dir}/openvpn-auth-verify" ./cmd/openvpn-auth-verify
  )
}

#######################################
# Builds clean Linux amd64/arm64 release tarballs and SHA256SUMS.txt into dist/.
# Globals:
#   REPO_ROOT
#######################################
build_release_packages() {
  local ver
  ver="$(resolve_version)"
  local dist_dir="${REPO_ROOT}/dist"

  rm -rf "${dist_dir}"
  mkdir -p "${dist_dir}"

  local arch
  for arch in amd64 arm64; do
    local stage_name="openvpn-admin-${ver}-linux-${arch}"
    local stage_dir="${dist_dir}/${stage_name}"
    mkdir -p "${stage_dir}/bin" "${stage_dir}/deployments/configs" \
      "${stage_dir}/deployments/openvpn" "${stage_dir}/scripts"

    build_binaries "linux" "${arch}" "${stage_dir}/bin"

    cp -a "${REPO_ROOT}/deployments/docker-compose.yml" \
      "${REPO_ROOT}/deployments/docker-compose.host.yml" \
      "${stage_dir}/deployments/"
    cp -a "${REPO_ROOT}/deployments/configs/config.example.yaml" \
      "${stage_dir}/deployments/configs/"
    cp -a "${REPO_ROOT}/deployments/openvpn/auth_verify" \
      "${REPO_ROOT}/deployments/openvpn/docker-entrypoint.sh" \
      "${stage_dir}/deployments/openvpn/"
    cp -a "${REPO_ROOT}/scripts/mysql57-init.sql" \
      "${REPO_ROOT}/scripts/openvpn-admin-wrapper.sh" \
      "${stage_dir}/scripts/"
    cp -a "${REPO_ROOT}/.env.example" "${REPO_ROOT}/LICENSE" "${REPO_ROOT}/VERSION" \
      "${stage_dir}/"

    if [[ -f "${REPO_ROOT}/README.md" ]]; then
      cp -a "${REPO_ROOT}/README.md" "${stage_dir}/"
    fi
    if [[ -d "${REPO_ROOT}/docs" ]]; then
      cp -a "${REPO_ROOT}/docs" "${stage_dir}/docs"
    fi

    tar -C "${dist_dir}" -czf "${dist_dir}/${stage_name}.tar.gz" "${stage_name}"
    rm -rf "${stage_dir}"
  done

  (
    cd "${dist_dir}"
    sha256sum ./*.tar.gz > SHA256SUMS.txt
  )
  echo "[build] Release packages created in ${dist_dir}:"
  ls -lh "${dist_dir}"
}

#######################################
# Builds (and optionally pushes) local single-arch container images.
# Globals:
#   REPO_ROOT, DEFAULT_IMAGE_PREFIX, IMAGE_PREFIX, PUSH_IMAGES
#######################################
build_container_images() {
  local ver
  local commit
  local build_time
  local prefix="${IMAGE_PREFIX:-${DEFAULT_IMAGE_PREFIX}}"
  local push_flag="${PUSH_IMAGES:-false}"

  ver="$(resolve_version)"
  commit="$(resolve_commit)"
  build_time="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

  local admin_ver="${prefix}:${ver}"
  local admin_latest="${prefix}:latest"
  echo "[build] Building container image ${admin_ver}..."
  docker build \
    -f "${REPO_ROOT}/build/package/Dockerfile.admin" \
    --build-arg "VERSION=${ver}" \
    --build-arg "GIT_COMMIT=${commit}" \
    --build-arg "BUILD_TIME=${build_time}" \
    -t "${admin_ver}" \
    -t "${admin_latest}" \
    "${REPO_ROOT}"

  local ovpn_ver="${prefix}-openvpn:${ver}"
  local ovpn_latest="${prefix}-openvpn:latest"
  echo "[build] Building container image ${ovpn_ver}..."
  docker build \
    -f "${REPO_ROOT}/build/package/Dockerfile.openvpn" \
    --build-arg "VERSION=${ver}" \
    --build-arg "GIT_COMMIT=${commit}" \
    --build-arg "BUILD_TIME=${build_time}" \
    -t "${ovpn_ver}" \
    -t "${ovpn_latest}" \
    "${REPO_ROOT}"

  if [[ "${push_flag}" == "true" ]]; then
    docker push "${admin_ver}"
    docker push "${admin_latest}"
    docker push "${ovpn_ver}"
    docker push "${ovpn_latest}"
  fi
}

#######################################
# Dispatches the requested build subcommand.
# Arguments:
#   $1: Subcommand (build | package | images; defaults to build)
#######################################
main() {
  local subcmd="${1:-build}"
  case "${subcmd}" in
    build)
      build_binaries
      ;;
    package)
      build_release_packages
      ;;
    images)
      build_container_images
      ;;
    *)
      err "Unknown subcommand '${subcmd}'. Expected: build | package | images"
      return 1
      ;;
  esac
}

main "$@"
