#!/bin/sh
#
# Copyright 2026 OpenVPN Admin Authors
# SPDX-License-Identifier: MIT
#
# Bootstraps Easy-RSA 3 PKI assets, default server.conf, shared group
# permissions for bind-mounted relative directories, NAT masquerading, and the
# auth_verify hook before launching the OpenVPN server daemon.

set -eu

OVPN_DIR="${OVPN_DATA_DIR:-/etc/openvpn}"
SERVER_DIR="${OVPN_SERVER_DIR:-${OVPN_DIR}/server}"
SCRIPTS_DIR="${OVPN_SCRIPTS_DIR:-${OVPN_DIR}/scripts}"
RUN_DIR="${OVPN_RUN_DIR:-/run/openvpn}"
CONF_PATH="${OVPN_SERVER_CONF_PATH:-${SERVER_DIR}/server.conf}"
OVPN_PORT="${OVPN_PORT:-1194}"
OVPN_PROTO="${OVPN_PROTO:-udp}"
OVPN_SERVER_NETWORK="${OVPN_SERVER_NETWORK:-10.8.0.0 255.255.255.0}"
OVPN_AUTO_INIT="${OVPN_AUTO_INIT:-true}"
OVPN_ENABLE_NAT="${OVPN_ENABLE_NAT:-true}"
EASYRSA_REQ_CN="${EASYRSA_REQ_CN:-OpenVPN Admin CA}"
APP_GID="${APP_GID:-1000}"

mkdir -p "${OVPN_DIR}" "${SERVER_DIR}" "${SCRIPTS_DIR}" "${RUN_DIR}" "${SERVER_DIR}/ccd"

ensure_pki() {
  if [ -f "${SERVER_DIR}/ca.crt" ] && \
     [ -f "${SERVER_DIR}/server.crt" ] && \
     [ -f "${SERVER_DIR}/server.key" ] && \
     [ -f "${SERVER_DIR}/tls-crypt.key" ]; then
    return 0
  fi

  if [ "${OVPN_AUTO_INIT}" != "true" ]; then
    echo "[openvpn] ERROR: missing PKI assets and OVPN_AUTO_INIT=false" >&2
    exit 1
  fi

  echo "[openvpn] Bootstrapping Easy-RSA 3 PKI..."
  PKI_WORK="${OVPN_DIR}/easyrsa-pki"
  rm -rf "${PKI_WORK}"
  mkdir -p "${PKI_WORK}"
  cp -a /usr/share/easy-rsa/* "${PKI_WORK}/"

  (
    cd "${PKI_WORK}"
    EASYRSA_BATCH=1 ./easyrsa init-pki
    EASYRSA_BATCH=1 EASYRSA_REQ_CN="${EASYRSA_REQ_CN}" ./easyrsa build-ca nopass
    EASYRSA_BATCH=1 ./easyrsa build-server-full server nopass
  )

  cp "${PKI_WORK}/pki/ca.crt" "${SERVER_DIR}/ca.crt"
  cp "${PKI_WORK}/pki/issued/server.crt" "${SERVER_DIR}/server.crt"
  cp "${PKI_WORK}/pki/private/server.key" "${SERVER_DIR}/server.key"
  openvpn --genkey secret "${SERVER_DIR}/tls-crypt.key"
}

ensure_server_config() {
  if [ -f "${CONF_PATH}" ]; then
    return 0
  fi

  cat > "${CONF_PATH}" <<EOF
# Managed by OpenVPN Admin
local 0.0.0.0
port ${OVPN_PORT}
proto ${OVPN_PROTO}
dev tun
topology subnet
server ${OVPN_SERVER_NETWORK}
keepalive 10 120
auth SHA256
data-ciphers AES-256-GCM:AES-128-GCM
script-security 2
verify-client-cert none
auth-user-pass-verify /etc/openvpn/scripts/auth_verify via-file
client-config-dir /etc/openvpn/server/ccd
management /run/openvpn/server-management.sock unix
status /etc/openvpn/server/openvpn-status.log
log-append /etc/openvpn/server/openvpn.log
ca /etc/openvpn/server/ca.crt
cert /etc/openvpn/server/server.crt
key /etc/openvpn/server/server.key
username-as-common-name
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
tls-crypt /etc/openvpn/server/tls-crypt.key
EOF
}

apply_shared_permissions() {
  # Keep server.key strictly root-only (0600), while granting group APP_GID
  # access to server.conf, ca.crt, tls-crypt.key, and runtime directories so the
  # rootless openvpn-admin container (1000:1000) works cleanly over relative host bind mounts.
  chown "0:${APP_GID}" "${SERVER_DIR}" "${SERVER_DIR}/ccd" "${SCRIPTS_DIR}" "${RUN_DIR}"
  chmod 0775 "${SERVER_DIR}" "${SERVER_DIR}/ccd" "${RUN_DIR}"
  chmod 0755 "${SCRIPTS_DIR}"

  if [ -f "${SERVER_DIR}/server.key" ]; then
    chown 0:0 "${SERVER_DIR}/server.key"
    chmod 0600 "${SERVER_DIR}/server.key"
  fi
  if [ -f "${SERVER_DIR}/tls-crypt.key" ]; then
    chown "0:${APP_GID}" "${SERVER_DIR}/tls-crypt.key"
    chmod 0640 "${SERVER_DIR}/tls-crypt.key"
  fi
  if [ -f "${SERVER_DIR}/ca.crt" ]; then
    chown "0:${APP_GID}" "${SERVER_DIR}/ca.crt"
    chmod 0644 "${SERVER_DIR}/ca.crt"
  fi
  if [ -f "${CONF_PATH}" ]; then
    chown "0:${APP_GID}" "${CONF_PATH}"
    chmod 0660 "${CONF_PATH}"
  fi
}

configure_nat() {
  if [ "${OVPN_ENABLE_NAT}" != "true" ]; then
    return 0
  fi
  SUBNET_IP="$(printf '%s' "${OVPN_SERVER_NETWORK}" | awk '{print $1}')"
  SUBNET_MASK="$(printf '%s' "${OVPN_SERVER_NETWORK}" | awk '{print $2}')"
  if command -v iptables >/dev/null 2>&1 && [ -n "${SUBNET_IP}" ] && [ -n "${SUBNET_MASK}" ]; then
    iptables -t nat -C POSTROUTING -s "${SUBNET_IP}/${SUBNET_MASK}" -j MASQUERADE 2>/dev/null || \
      iptables -t nat -A POSTROUTING -s "${SUBNET_IP}/${SUBNET_MASK}" -j MASQUERADE || true
  fi
}

ensure_pki
ensure_server_config

cp /opt/openvpn-admin/auth_verify "${SCRIPTS_DIR}/auth_verify"
chmod 0755 "${SCRIPTS_DIR}/auth_verify"

apply_shared_permissions
configure_nat

umask 0007
exec openvpn --config "${CONF_PATH}"
