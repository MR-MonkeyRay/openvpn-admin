# OpenVPN 静态认证器 (`openvpn-auth-verify`) 说明

`openvpn-auth-verify` 是与 `openvpn-admin` 同源编译的零 CGO 纯 Go 静态外部认证程序，用于响应 OpenVPN 服务端的 `auth-user-pass-verify ... via-file` 钩子，对客户端提交的账号密码执行毫秒级校验。

相关源码位置：
- CLI 入口：`cmd/openvpn-auth-verify/main.go`
- 快照同步与验密逻辑：`internal/authcache/authcache.go`
- 容器包装脚本：`deployments/openvpn/auth_verify`

## 1. 调用链路与凭据文件协议

在受管的 `server.conf` 中，OpenVPN 按如下指令接入认证器：

```conf
script-security 2
verify-client-cert none
username-as-common-name
auth-user-pass-verify /etc/openvpn/scripts/auth_verify via-file
```

1. 客户端发起连接或触发密钥重协商时，OpenVPN 创建仅当前进程可读的两行临时凭据文件，并将文件路径作为第 1 个位置参数传给 `/etc/openvpn/scripts/auth_verify`。
2. 包装脚本设置默认环境变量 `AUTH_DB_DRIVER=${AUTH_DB_DRIVER:-sqlite}` 与 `AUTH_CACHE_DB_PATH=${AUTH_CACHE_DB_PATH:-/var/lib/openvpn-admin/auth-cache.db}`，随后通过 `exec /usr/local/bin/openvpn-auth-verify "$@"` 直接替换为静态二进制进程。
3. `openvpn-auth-verify` 在 **5 秒硬超时**内解析凭据文件（兼容 `\r\n` 换行）：
   - **第 1 行**：执行 `strings.TrimSpace` 提取用户名；
   - **第 2 行**：**原样保留（不裁剪首尾空格）**作为待验密码；
   - 若文件少于两行，或用户名/密码任一为空，按凭据无效处理并以退出码 `1` 拒绝连接。

## 2. 命令行参数与环境变量

参数优先级为：**代码内置默认值 → 环境变量 → CLI 命令行标志**。

| CLI 标志 | 对应环境变量（按回退顺序） | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-version` | — | `false` | 输出版本信息并以退出码 `0` 退出（无需传凭据文件路径） |
| `-driver` | `AUTH_DB_DRIVER` | `"sqlite"` | 认证数据源驱动：`"sqlite"` 或 `"mysql"`（不区分大小写） |
| `-cache-path` | `AUTH_CACHE_DB_PATH` | `"/var/lib/openvpn-admin/auth-cache.db"` | `-driver=sqlite` 时只读打开的 SQLite 快照文件路径 |
| `-mysql-dsn` | `AUTH_MYSQL_DSN` > `DB_DSN` | `""` | `-driver=mysql` 时必填的 `go-sql-driver/mysql` 连接串 |
| `<credentials_file>` | —（位置参数 1） | 无（必填） | OpenVPN 生成的两行临时凭据文件路径 |

## 3. 双数据源工作模式

### 3.1 只读 SQLite 快照模式（默认推荐，`-driver sqlite`）

- **写入侧（`openvpn-admin`）**：服务启动 `Bootstrap` 时在单事务内全量对账重建 `auth-cache.db`；运行期管理员创建、更新、启停、软删除用户或重置密码时，实时 upsert 对应用户的最小凭据投影（`user_id`、`username`、`password_hash`、`status`、`expires_at`、`exported_at`）。
- **只读挂载设计**：`SnapshotWriter` 显式采用 `_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)` 而非 `WAL` 模式，从而让以 `:ro` 只读卷挂载目录的 `openvpn` 容器（通过 `file:<path>?mode=ro&_pragma=busy_timeout(3000)` 打开）无需写权限创建 `-wal`/`-shm` 附属文件即可并发读取。
- **隔离优势**：即便 `openvpn-admin` 主库使用外部 MySQL 5.7+，`openvpn` 容器也无需访问数据库网络或持有任何数据库凭据。

### 3.2 MySQL 5.7+ 直连只读模式（`-driver mysql`）

适用于 OpenVPN 节点与 `openvpn-admin` 跨主机部署、无共享文件系统的场景：

1. 按 `scripts/mysql57-init.sql` 创建仅具备 `SELECT ON openvpn_admin.auth_cache` 权限的只读账号 `openvpn_auth_ro`；
2. 在 OpenVPN 侧为认证包装脚本注入环境变量：
   ```bash
   export AUTH_DB_DRIVER="mysql"
   export AUTH_MYSQL_DSN="openvpn_auth_ro:password@tcp(10.0.0.15:3306)/openvpn_admin?charset=utf8mb4&collation=utf8mb4_unicode_ci&allowNativePasswords=true"
   ```

## 4. 认证判定条件与退出码契约

### 4.1 判定顺序

认证器仅对 `auth_cache` 表执行只读 `SELECT` 查询（不会回写主库 `users.last_vpn_login_at` 或 `audit_logs`），依次校验以下全部条件：

1. 凭据文件存在可读，且包含非空用户名与非空密码；
2. `auth_cache` 表中存在精确匹配的 `username`；
3. 账号 `status` 严格为 `"active"`（`"disabled"` 或 `"deleted"` 均拒绝）；
4. 未设置 `expires_at`，或 `expires_at` 严格晚于当前 UTC 时间（`expires_at > now`）；
5. 密码通过 Argon2id 恒定时间（`subtle.ConstantTimeCompare`）哈希比对。

### 4.2 进程退出码

退出码结合 OpenVPN 外部认证约定（`0` / `1`）与 BSD `<sysexits.h>` 诊断码（`64` / `70`）：

| 退出码 | 语义标识 | 触发场景 |
| :---: | :--- | :--- |
| `0` | 通过 (`EXIT_SUCCESS`) | 账号状态、有效期与 Argon2id 密码全部校验通过（或执行 `-version`） |
| `1` | 拒绝 (`EXIT_REJECTED`) | 凭据文件为空/格式残缺、用户不存在、已停用/删除、已到期或密码不匹配 |
| `64` | 用法错误 (`EX_USAGE`) | 非法 CLI 标志、缺少 `<credentials_file>` 参数、不支持的 `-driver` 或 `-driver=mysql` 时缺失 DSN |
| `70` | 内部故障 (`EX_SOFTWARE`) | 凭据文件不存在/无读权限、`auth-cache.db` 文件缺失/损坏或 MySQL 连接查询失败 |

安全保证：无论触发何种异常，`openvpn-auth-verify` 仅向 `stderr` 输出脱敏诊断错误，绝不打印密码或凭据文件内容。

## 5. 本地命令行自测

```bash
umask 0077
printf 'admin\nChangeMeStrongAdmin!2026\n' > /tmp/ovpn-cred.txt

AUTH_CACHE_DB_PATH=./deployments/data/admin/auth-cache.db \
  ./bin/openvpn-auth-verify /tmp/ovpn-cred.txt
echo "exit code: $?"

rm -f /tmp/ovpn-cred.txt
```
