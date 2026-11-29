-- Copyright 2026 OpenVPN Admin Authors
-- SPDX-License-Identifier: MIT
--
-- MySQL 5.7+ database and least-privilege account provisioning example.
-- Review and replace the placeholder password before executing as root:
--   mysql -h 127.0.0.1 -P 3306 -u root -p < scripts/mysql57-init.sql

CREATE DATABASE IF NOT EXISTS openvpn_admin
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

-- MySQL 5.7 account creation with mysql_native_password authentication.
CREATE USER IF NOT EXISTS 'openvpn_admin'@'%'
  IDENTIFIED WITH mysql_native_password BY 'change_me_strong_db_password';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER
  ON openvpn_admin.* TO 'openvpn_admin'@'%';

-- Optional read-only account when openvpn-auth-verify queries MySQL directly
-- instead of mounting the local SQLite auth-cache.db snapshot.
CREATE USER IF NOT EXISTS 'openvpn_auth_ro'@'%'
  IDENTIFIED WITH mysql_native_password BY 'change_me_readonly_auth_password';

GRANT SELECT ON openvpn_admin.auth_cache TO 'openvpn_auth_ro'@'%';

FLUSH PRIVILEGES;
