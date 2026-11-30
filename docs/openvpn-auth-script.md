# OpenVPN 静态认证器 (`openvpn-auth-verify`) 说明

本文档说明 OpenVPN Admin 重构版中 `auth-user-pass-verify` 认证器的工作原理、双数据源模式、标准退出码与本地排障方法。

对应源码位置：

- CLI 入口：`cmd/openvpn-auth-verify/main.go`
- 缓存同步与校验逻辑：`internal/authcache/authcache.go`
- 容器包装脚本：`deployments/openvpn/auth_verify`

## 1. OpenVPN 接入方式

在受管的 `server.conf` 中，OpenVPN 以 `via-file` 模式调用外部认证程序：

```conf
script-security 2
verify-client-cert none
username-as-common-name
auth-user-pass-verify /etc/openvpn/scripts/auth_verify via-file
```

当客户端发起连接或密钥重协商时，OpenVPN 会创建包含两行内容（第一行为用户名，第二行为密码）的临时文件，并将该文件路径作为第一个位置参数传递给 `/etc/openvpn/scripts/auth_verify`，后者直接 `exec` 调用纯 Go 静态二进制 `/usr/local/bin/openvpn-auth-verify`。

相较于早期依赖 Node.js 运行时的脚本实现，静态 Go 二进制启动耗时低于毫秒级，且无需在 VPN 容器内安装任何语言解释器。

## 2. 支持的认证数据源

`openvpn-auth-verify` 原生支持两种后端数据源（通过 `-driver` 或环境变量 `AUTH_DB_DRIVER` 切换）：

### 2.1 只读 SQLite 快照模式（默认推荐，`AUTH_DB_DRIVER=sqlite`）

- 默认路径：`/var/lib/openvpn-admin/auth-cache.db`（可通过 `AUTH_CACHE_DB_PATH` 或 `-cache-path` 覆盖）。
- `openvpn-admin` 在创建用户、修改状态、重置密码及服务启动自检时，会自动将最小凭据投影同步写入 `auth-cache.db`（采用 `journal_mode=DELETE`，兼容 `:ro` 只读卷挂载）。
- 优势：即使 `openvpn-admin` 主业务库采用外部 MySQL 5.7，`openvpn` 容器也无需访问数据库网络或持有数据库凭据。

### 2.2 MySQL 5.7+ 直连模式（`AUTH_DB_DRIVER=mysql`）

适用于 `openvpn` 与 `openvpn-admin` 分离部署在无共享存储的不同节点上的场景：

```bash
AUTH_DB_DRIVER=mysql \
AUTH_MYSQL_DSN="openvpn_auth_ro:password@tcp(10.0.0.15:3306)/openvpn_admin?charset=utf8mb4&allowNativePasswords=true" \
openvpn-auth-verify /tmp/ovpn-cred.txt
```

建议按 `scripts/mysql57-init.sql` 为认证器分配仅具备 `SELECT ON openvpn_admin.auth_cache` 权限的最小只读账号 `openvpn_auth_ro`。

## 3. 认证判定条件

认证器按顺序校验以下全部条件，任一不满足即拒绝连接：

1. 凭据文件格式合法且用户名、密码均非空；
2. `auth_cache` 中存在匹配的 `username`；
3. 账号 `status` 为 `active`（非 `disabled` 或 `deleted`）；
4. 若设置了 `expires_at`，当前 UTC 时间早于到期时间；
5. Argon2id 密码哈希通过恒定时间（Constant-Time）比对。

## 4. 标准退出码契约（`sysexits.h`）

| 退出码 | 常量语义 | 触发场景 |
| :---: | :--- | :--- |
| `0` | `EXIT_SUCCESS` | 用户名、状态、有效期与 Argon2id 密码全部校验通过 |
| `1` | `EXIT_REJECTED` | 用户不存在、已禁用/删除、已过期或密码错误 |
| `64` | `EX_USAGE` | 缺少凭据文件路径参数、命令行标志非法或未提供必需 DSN |
| `70` | `EX_SOFTWARE` | 认证缓存库文件不存在/不可读或数据库连接查询异常 |

安全约束：认证器在任何错误分支下均绝不向 `stdout` / `stderr` 输出明文密码或凭据文件内容。

## 5. 本地命令行自测

```bash
printf 'alice\nvpn-secret-password\n' > /tmp/ovpn-cred.txt
chmod 0600 /tmp/ovpn-cred.txt

AUTH_CACHE_DB_PATH=./data/auth-cache.db ./bin/openvpn-auth-verify /tmp/ovpn-cred.txt
echo "exit code: $?"

rm -f /tmp/ovpn-cred.txt
```
