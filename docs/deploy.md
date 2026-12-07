# OpenVPN Admin 部署与运维指南

本文档涵盖 OpenVPN Admin 的容器化与二进制生产部署、目录权限模型、SQLite / MySQL 5.7+ 数据库接入、全量配置参数、HTTPS 反向代理加固与备份排障流程。

## 1. 部署架构与相对目录规范

`deployments/` 目录为自包含部署单元（可随 Release 归档包独立拷贝至目标服务器运行）：

1. **纯 GHCR 官方镜像**：`docker-compose.yml` 与 `docker-compose.host.yml` 直接拉取 `ghcr.io/mr-monkeyray/openvpn-admin:latest`（非特权 `USER 1000:1000`、`read_only: true`、`no-new-privileges:true`）与 `ghcr.io/mr-monkeyray/openvpn-admin-openvpn:latest`（均配置 `pull_policy: always`），无需在生产主机编译。
2. **纯相对路径挂载（零命名卷）**：持久化数据全部位于 `deployments/data/` 下，便于权限审计与冷备迁移：

```text
deployments/
├── docker-compose.yml              # 一体化编排（openvpn + openvpn-admin，可选 --profile mysql）
├── docker-compose.host.yml         # 宿主机已有 OpenVPN 场景的管理面板编排
├── configs/
│   ├── config.example.yaml         # 服务端配置模板
│   └── config.yaml                 # 正式运行配置（只读挂载至 /etc/openvpn-admin/config.yaml:ro）
└── data/
    ├── admin/                      # 挂载至 /app/data（含 app.db、auth-cache.db、exports/）及 openvpn 容器 /var/lib/openvpn-admin:ro
    ├── logs/                       # 挂载至 /app/logs（管理端默认向容器 stdout/stderr 输出日志，预留用于重定向）
    ├── mysql/                      # 容器化 MySQL 5.7 数据目录（仅 --profile mysql 使用）
    └── openvpn/
        ├── server/                 # server.conf、ca.crt、server.crt、server.key、tls-crypt.key、ccd/、openvpn-status.log
        ├── scripts/                # 容器启动时自动注入的 auth_verify 包装脚本
        └── run/                    # OpenVPN Unix 管理套接字 server-management.sock
```

### 跨容器文件权限模型

`openvpn-admin` 固定以 UID/GID `1000:1000` 运行，而 `openvpn` 容器入口脚本（`deployments/openvpn/docker-entrypoint.sh`）以 `root` 完成初始化后执行 `apply_shared_permissions`：

- 将 `server.key` 锁定为 `0:0`（`0600`），杜绝管理面板容器读取服务端私钥；
- 将 `server/`、`ccd/`、`run/` 设为 `0:1000`（`0775`），`server.conf` 设为 `0660`，`tls-crypt.key` 设为 `0640`，`ca.crt` 设为 `0644`，并以 `umask 0007` 启动 `openvpn`，使 `openvpn-admin` 可安全读写 `server.conf`、连接管理套接字并读取 `ca.crt` / `tls-crypt.key` 生成客户端配置包。

> 注意：当 `ca.crt`、`server.crt`、`server.key`、`tls-crypt.key` 四项全部存在时，容器重启不会改动现有 PKI；若缺失其中任一文件且 `OVPN_AUTO_INIT=true`（默认），入口脚本将重新初始化整套 Easy-RSA 3 PKI 并覆盖已有证书。

## 2. 四种部署形态操作步骤

### 2.1 前置检查

```bash
ls -l /dev/net/tun || sudo modprobe tun
docker compose version
```

### 2.2 形态一：默认一体化部署（内置 SQLite）

```bash
cd deployments
mkdir -p data/admin data/logs data/openvpn/server data/openvpn/scripts data/openvpn/run
cp configs/config.example.yaml configs/config.yaml
chown -R 1000:1000 data/admin data/logs

# 编辑 configs/config.yaml，替换 base_url、session_secret、bootstrap_admin_password 与 public_host
# 执行配置预检：
docker compose run --rm openvpn-admin -config /etc/openvpn-admin/config.yaml -preflight

# 启动服务
docker compose up -d openvpn openvpn-admin
```

### 2.3 形态二：接入外部或容器化 MySQL 5.7+

- **接入外部 MySQL 5.7+**：
  1. 修改 `scripts/mysql57-init.sql` 中的密码占位符，在目标实例上执行建库与最小权限授权（`openvpn_admin` 仅授予 `SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER`）：
     ```bash
     mysql -h 127.0.0.1 -P 3306 -u root -p < scripts/mysql57-init.sql
     ```
  2. 在 `configs/config.yaml` 中设置 `database.driver: "mysql"`，并将 `database.mysql.host` 指向数据库地址（访问宿主机本机数据库可填 `"host.docker.internal"`）。
- **启用内置容器化 MySQL 5.7**（镜像固定 `platform: linux/amd64`，ARM64 主机建议使用外部数据库）：
  1. 创建目录 `mkdir -p deployments/data/mysql`，并在 `deployments/.env` 中设置 `MYSQL_ROOT_PASSWORD` 与 `MYSQL_PASSWORD`；
  2. 在 `configs/config.yaml` 中设置 `database.driver: "mysql"`、`database.mysql.host: "mysql"` 及相同密码；
  3. 启动：`docker compose --profile mysql up -d`。

### 2.4 形态三：宿主机已有 OpenVPN（`docker-compose.host.yml`）

当宿主机已通过 `systemd` 运行 `openvpn-server@server.service` 时，使用 `docker-compose.host.yml`（默认 bridge 网络）仅运行管理面板：

1. 在宿主机安装认证器、包装脚本与宿主机运维辅助脚本（注意：`docker-compose.host.yml` 默认只读挂载 `/usr/local/bin/openvpn-admin-wrapper:ro`，必须在 `docker compose up` 前安装该文件，否则 Docker 会在宿主机自动创建同名空目录）：
   ```bash
   sudo install -m 0755 bin/openvpn-auth-verify /usr/local/bin/openvpn-auth-verify
   sudo install -m 0755 deployments/openvpn/auth_verify /etc/openvpn/scripts/auth_verify
   sudo install -m 0755 scripts/openvpn-admin-wrapper.sh /usr/local/bin/openvpn-admin-wrapper
   ```
2. 在宿主机 `/etc/openvpn/scripts/auth_verify`（或 `systemd` 环境变量）中将 `AUTH_CACHE_DB_PATH` 指向实际的宿主机 `auth-cache.db` 路径，并确保 `/etc/openvpn/server`（排除 `0600` 的 `server.key`）与 `/run/openvpn` 对 GID `1000` 具备相应读写权限。
3. 启动管理面板：
   ```bash
   cd deployments
   mkdir -p data/admin data/logs && chown -R 1000:1000 data/admin data/logs
   cp configs/config.example.yaml configs/config.yaml
   docker compose -f docker-compose.host.yml up -d
   ```
4. 在控制台更新 `server.conf` 后，可在宿主机使用包装脚本执行语法检查与服务重启（`openvpn-admin` 后端不自动调用该脚本）：
   ```bash
   sudo /usr/local/bin/openvpn-admin-wrapper test-config server /etc/openvpn/server/server.conf
   sudo /usr/local/bin/openvpn-admin-wrapper restart-service server
   ```

### 2.5 形态四：宿主机纯二进制部署

解压对应架构的 Release 归档包后，可先执行数据库迁移再启动服务：

```bash
./bin/openvpn-admin -config /etc/openvpn-admin/config.yaml -preflight
./bin/openvpn-admin -config /etc/openvpn-admin/config.yaml -migrate-only
./bin/openvpn-admin -config /etc/openvpn-admin/config.yaml
```

## 3. 生产安全基线与反向代理配置

### 3.1 生产模式强制预检规则

当 `environment: "production"`（不区分大小写）时，启动与 `-preflight` 强制校验以下 4 项：

1. `server.base_url` 必须以 `https://` 开头；
2. `security.session_secret` 去空白后长度 `>= 32`，且不得为开发默认值（`dev-insecure-session-secret-change-in-production` / `change-me-with-32-plus-random-bytes`）；
3. `security.bootstrap_admin_password` 去空白后长度 `>= 8`，且不得为弱默认值（`admin` / `admin123456` / `change-me-now`）；
4. `server.trust_proxy` 必须为 `true`。

> 安全提示：`configs/config.example.yaml` 中的示例密钥与初始密码为通过 CI 预检而设的合规长度占位符，**生产部署前必须重新生成随机密钥（如 `openssl rand -hex 32`）并修改初始密码**。

### 3.2 反向代理与 HTTPS 头部约定

- `Secure` Cookie 属性与 `Strict-Transport-Security` 响应头**完全由 `server.base_url` 是否为 `https://` 决定**（服务端不解析 `X-Forwarded-Proto`）。
- 当 `server.trust_proxy: true` 时，登录限流与审计日志依次从 `X-Forwarded-For` 首段 IP、`X-Real-IP` 提取真实客户端地址；生产环境应将宿主机映射端口绑定在回环地址（如在 `deployments/.env` 或编排中限制 `127.0.0.1:3000:3000`），防止绕过反向代理伪造请求头。

Nginx 反向代理最小配置示例：

```nginx
server {
    listen 443 ssl http2;
    server_name vpn-admin.example.com;

    ssl_certificate     /etc/ssl/certs/vpn-admin.crt;
    ssl_certificate_key /etc/ssl/private/vpn-admin.key;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

## 4. 配置参数与环境变量全集

- **覆盖优先级**：内置默认值 → YAML 配置文件 → 进程环境变量（空白字符串忽略）。
- **Compose 注意事项**：默认 `docker-compose*.yml` 中的 `openvpn-admin` 容器通过 `-config /etc/openvpn-admin/config.yaml` 加载配置，未挂载 `.env` 至容器进程环境；`deployments/.env` 默认仅用于替换 Compose 文件自身的端口、卷路径及 `openvpn` / `mysql` 容器参数（详见根目录 `.env.example`）。
- **YAML 严格语法**：未知字段直接报错；任何字段显式设为 `null`、`~` 或冒号后留空均会报错退出。

| YAML 配置项 | 进程环境变量（按优先级排序） | 类型 | 代码内置默认值 | 约束与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `environment` | `APP_ENV` > `ENV` > `NODE_ENV` | `string` | `"development"` | `"production"` 启用生产安全预检；其余值按非生产模式处理 |
| `server.host` | `APP_HOST` | `string` | `"0.0.0.0"` | HTTP 监听网卡地址 |
| `server.port` | `PORT` > `APP_PORT` | `int` | `3000` | 范围 `1..65535` |
| `server.base_url` | `APP_BASE_URL` | `string` | `"http://127.0.0.1:3000"` | 合法 `http(s)` URL；`https://` 时启用 `Secure` Cookie 与 HSTS |
| `server.trust_proxy` | `TRUST_PROXY` > `APP_TRUST_PROXY` | `bool` | `false` | 信任 `X-Forwarded-For` / `X-Real-IP`；生产模式必填 `true` |
| `server.read_header_timeout` | — | `duration` | `5s` | HTTP 请求头读取超时 |
| `server.read_timeout` | — | `duration` | `15s` | HTTP 请求读取超时 |
| `server.write_timeout` | — | `duration` | `15s` | HTTP 响应写入超时 |
| `server.idle_timeout` | — | `duration` | `60s` | Keep-Alive 空闲连接超时 |
| `server.shutdown_timeout` | — | `duration` | `10s` | 收到 `SIGINT`/`SIGTERM` 后的优雅停机超时 |
| `database.driver` | `DB_DRIVER` | `string` | `"sqlite"` | `"sqlite"` 或 `"mysql"` |
| `database.sqlite.path` | `APP_DB_PATH` > `SQLITE_PATH` | `string` | `"./data/app.db"` | SQLite 主库文件路径（自动启用 WAL 模式） |
| `database.sqlite.busy_timeout` | — | `duration` | `5s` | SQLite 锁等待超时（`<=0` 时回退 `5s`） |
| `database.mysql.dsn` | `DB_DSN` > `MYSQL_DSN` | `string` | `""` | 非空时直接采用该 DSN，忽略下方 `host`/`port`/`name`/`user`/`password`/`tls` 与超时项（连接池参数仍生效） |
| `database.mysql.host` | `MYSQL_HOST` | `string` | `"127.0.0.1"` | MySQL 主机地址（`dsn` 为空时必填） |
| `database.mysql.port` | `MYSQL_PORT` | `int` | `3306` | 范围 `1..65535` |
| `database.mysql.name` | `MYSQL_DATABASE` | `string` | `"openvpn_admin"` | 数据库名（`dsn` 为空时必填） |
| `database.mysql.user` | `MYSQL_USER` | `string` | `"openvpn_admin"` | 数据库用户名（`dsn` 为空时必填） |
| `database.mysql.password` | `MYSQL_PASSWORD` | `string` | `""` | 数据库密码 |
| `database.mysql.tls` | `MYSQL_TLS` | `string` | `"false"` | `"false"`、`"true"`、`"skip-verify"` 或 `"preferred"` |
| `database.mysql.max_open_conns` | — | `int` | `25` | 最大打开连接数（必须 `>= 1`） |
| `database.mysql.max_idle_conns` | — | `int` | `10` | 最大空闲连接数 |
| `database.mysql.conn_max_lifetime` | — | `duration` | `15m` | 连接最大存活时间 |
| `database.mysql.connect_timeout` | — | `duration` | `5s` | TCP 建连超时（仅 `dsn` 为空时自动拼入） |
| `database.mysql.read_timeout` | — | `duration` | `10s` | I/O 读超时（仅 `dsn` 为空时自动拼入） |
| `database.mysql.write_timeout` | — | `duration` | `10s` | I/O 写超时（仅 `dsn` 为空时自动拼入） |
| `auth_cache.enabled` | `AUTH_CACHE_ENABLED` | `bool` | `true` | 是否维护独立 SQLite `auth-cache.db` 快照 |
| `auth_cache.path` | `AUTH_CACHE_DB_PATH` | `string` | `"./data/auth-cache.db"` | 快照文件路径（`enabled: true` 时必填） |
| `security.session_secret` | `SESSION_SECRET` | `string` | `"dev-insecure-session-secret-change-in-production"` | HMAC-SHA256 密钥；生产模式必须 `>= 32` 字符且非内置开发值 |
| `security.session_cookie_name` | `SESSION_COOKIE_NAME` | `string` | `"openvpn_admin.sid"` | 会话 Cookie 名（不能为空） |
| `security.session_ttl` | — | `duration` | `12h` | 服务端会话有效期（必须 `> 0`） |
| `security.login_rate_limit_enabled` | — | `bool` | `true` | 是否开启登录接口单 IP 令牌桶限流 |
| `security.login_rate_limit_rps` | — | `float64` | `2.0` | 每秒令牌填充速率 |
| `security.login_rate_limit_burst` | — | `int` | `10` | 最大突发请求数 |
| `security.bootstrap_admin_username` | `INIT_ADMIN_USERNAME` | `string` | `"admin"` | 首次启动自动创建的管理员账号（设为 `""` 则跳过） |
| `security.bootstrap_admin_password` | `INIT_ADMIN_PASSWORD` | `string` | `"admin123456"` | 初始管理员密码；生产模式必须 `>= 8` 字符且非弱默认值 |
| `openvpn.instance_name` | `OVPN_INSTANCE_NAME` | `string` | `"server"` | 界面展示的单元名 `openvpn-server@<name>.service` |
| `openvpn.public_host` | `OVPN_PUBLIC_HOST` > `DEFAULT_REMOTE_HOST` | `string` | `""` | 客户端 `.ovpn` 默认连接地址（`""` 时回退 `base_url` 主机名 → `"vpn.example.com"`） |
| `openvpn.port` | `OVPN_PORT` | `int` | `1194` | 首次初始化 `server.conf` 时的默认端口 |
| `openvpn.proto` | `OVPN_PROTO` | `string` | `"udp"` | 首次初始化 `server.conf` 时的默认协议 |
| `openvpn.server_network` | `OVPN_SERVER_NETWORK` | `string` | `"10.8.0.0 255.255.255.0"` | 首次初始化 `server.conf` 时的默认 VPN 子网 |
| `openvpn.server_conf_path` | `OVPN_SERVER_CONF_PATH` | `string` | `"./data/server.conf"` | 受管 `server.conf` 文件路径 |
| `openvpn.auth_script_path` | `OVPN_AUTH_SCRIPT_PATH` | `string` | `"/etc/openvpn/scripts/auth_verify"` | 初始化 `server.conf` 时写入的认证脚本路径 |
| `openvpn.management_socket` | `OVPN_MGMT_SOCKET` | `string` | `"/run/openvpn/server-management.sock"` | OpenVPN Unix 管理套接字路径 |
| `openvpn.status_path` | `OVPN_STATUS_PATH` | `string` | `"/etc/openvpn/server/openvpn-status.log"` | 状态日志回退读取路径 |
| `openvpn.log_path` | `OVPN_LOG_PATH` | `string` | `"/etc/openvpn/server/openvpn.log"` | 初始化 `server.conf` 时写入的日志路径 |
| `openvpn.export_dir` | `EXPORT_DIR` | `string` | `"./data/exports"` | 客户端 `.ovpn` / `.zip` 产物保存目录 |
| `openvpn.wrapper_path` | `APP_WRAPPER_PATH` | `string` | `"/usr/local/bin/openvpn-admin-wrapper"` | 宿主机包装脚本预留路径（服务端不自动执行） |
| `openvpn.backup_retention_count` | `BACKUP_RETENTION_COUNT` | `int` | `20` | `config_versions` 历史版本保留条数（必须 `>= 1`） |

## 5. 日常运维、备份与常见排障

### 5.1 配置生效与滚动升级

```bash
# 在 Web 控制台修改并应用 server.conf 后，重启 openvpn 容器使新参数生效：
cd deployments && docker compose restart openvpn

# 滚动拉取最新 GHCR 镜像并更新服务：
cd deployments && docker compose pull && docker compose up -d
```

### 5.2 数据备份

- **配置文件与 PKI 密钥**：备份 `deployments/configs/config.yaml` 与 `deployments/data/openvpn/server/`（含 `ca.crt`、`server.crt`、`server.key`、`tls-crypt.key`、`server.conf`）。
- **应用数据**：
  - SQLite 模式：备份 `deployments/data/admin/`（在线热备建议执行 `sqlite3 deployments/data/admin/app.db ".backup '/backup/app.db'"`）。
  - MySQL 5.7+ 模式：备份 `deployments/data/admin/exports/` 并对数据库执行 `mysqldump --single-transaction --set-gtid-purged=OFF openvpn_admin > /backup/openvpn_admin.sql`。

### 5.3 常见问题排查

- **启动报错 `explicit null value is forbidden at "<key>"`**：`config.yaml` 中存在 `key: null`、`key: ~` 或冒号后未填值的空键，将其注释或填入具体值即可。
- **启动报错 `open /app/data/app.db: permission denied`**：宿主机 `deployments/data/admin` 未授予 UID `1000` 写权限，执行 `chown -R 1000:1000 deployments/data/admin deployments/data/logs`。
- **导出客户端配置报错 `read required CA certificate` 或 `tls-crypt.key`**：确认 `openvpn` 容器已完成首次 PKI 初始化，且 `server.conf` 同目录下存在对 GID `1000` 可读的 `ca.crt` 与 `tls-crypt.key`（或 `tls-auth.key`）。
