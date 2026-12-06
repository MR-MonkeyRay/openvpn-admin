#!/bin/bash
#
# Copyright 2026 OpenVPN Admin Authors
# SPDX-License-Identifier: MIT
#
# Controlled host-mode privileged wrapper for validating OpenVPN syntax and
# managing systemd openvpn-server@<instance>.service units.

set -euo pipefail

#######################################
# Prints usage instructions to STDERR.
#######################################
usage() {
  echo "usage: openvpn-admin-wrapper <test-config|restart-service|status-service> [instance] [conf_path]" >&2
}

main() {
  local action="${1:-}"
  local instance="${2:-server}"
  local conf_path="${3:-/etc/openvpn/server/server.conf}"

  if [[ ! "${instance}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "invalid instance name: ${instance}" >&2
    exit 64
  fi

  case "${action}" in
    test-config)
      exec /usr/sbin/openvpn --config "${conf_path}" --test-parse
      ;;
    restart-service)
      exec /usr/bin/systemctl restart "openvpn-server@${instance}.service"
      ;;
    status-service)
      exec /usr/bin/systemctl status "openvpn-server@${instance}.service" --no-pager
      ;;
    *)
      usage
      exit 64
      ;;
  esac
}

main "$@"
