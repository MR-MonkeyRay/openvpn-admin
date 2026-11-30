# OpenVPN Admin 部署与运维指南

本文档介绍 OpenVPN Admin 重构版（Go 1.27 单二进制架构）的生产部署形态、SQLite / MySQL 5.7 数据库配置、反向代理安全加固与日常运维流程。

## 1. 部署架构模式

仓库在 `deployments/` 下提供两套开箱即用的容器编排方案，同时在 GitHub Release 中提供预编译的 `linux/amd64` 与 `linux/arm64` 原生静态二进制包：

1. **一体化容器模式（推荐，`deployments/docker-compose.yml`）**：
   - `openvpn-admin`：非特权运行（`UID:GID 1000:1000`、`read_only: true`），提供嵌入式 Web 控制台、REST API、配置管理与认证快照同步。
   - `openvpn`：基于 Alpine 3.24 + OpenVPN 2.6 + Easy-RSA 3 + 静态 `openvpn-auth-verify` 二进制构建，支持 `amd64` 与 `arm64`。
   - `mysql`（可选 `--profile mysql`）：官方 `mysql:5.7` 服务实例，预配置 `utf8mb4_unicode_ci` 与 InnoDB 动态行参数。
2. **宿主机已有 OpenVPN 模式（`deployments/docker-compose.host.yml`）**：
   - 宿主机保留原生 `openvpn-server@server.service`，仅容器化运行 `openvpn-admin` 并挂载宿主机配置、脚本与运行目录。

## 2. 宿主机前置检查

一体化模式下需确认宿主机已启用 `tun` 设备并放通 VPN 端口（默认 `1194/udp`）：

```bash
ls -l /dev/net/tun || sudo modprobe tun
docker compose version
```

## 3. 配置方式（YAML 与环境变量）

服务支持两种等价配置入口（环境变量优先级高于 YAML 文件）：

- **方式 A：`.env` 环境变量（适合 Docker Compose 快速部署）**
  ```bash
  cp .env.example .env
  ```
- **方式 B：`config.yaml` 配置文件（适合二进制直跑或精细化连接池控制）**
  ```bash
  cp deployments/configs/config.example.yaml deployments/configs/config.yaml
  openvpn-admin -config deployments/configs/config.yaml
  ```
  > 注意：YAML 解析器启用了严格字段检查与非 `null` 约束，不需要自定义的可选项请保持注释状态，切勿填写 `: null`。

### 3.1 使用 SQLite（默认）

```dotenv
DB_DRIVER=sqlite
APP_DB_PATH=/app/data/app.db
AUTH_CACHE_DB_PATH=/app/data/auth-cache.db
```

### 3.2 使用外部或容器化 MySQL 5.7

若接入外部 MySQL 5.7 实例，请先使用管理员账号执行初始化脚本（执行前请修改脚本内示例密码）：

```bash
mysql -h <MYSQL_HOST> -P 3306 -u root -p < scripts/mysql57-init.sql
```

随后在 `.env` 中配置：

```dotenv
DB_DRIVER=mysql
MYSQL_HOST=10.0.0.15
MYSQL_PORT=3306
MYSQL_DATABASE=openvpn_admin
MYSQL_USER=openvpn_admin
MYSQL_PASSWORD=your_strong_mysql57_password
MYSQL_TLS=false
```

服务启动时将自动创建 `schema_migrations` 并在 MySQL 5.7 上幂等建表，同时将账号凭据实时同步至共享只读 `auth-cache.db`（使 `openvpn` 容器无需持有主数据库写账号即可完成高速本地认证）。

## 4. 生产环境安全基线预检

当 `APP_ENV=production`（或 `environment: "production"`）时，服务内置强制安全校验（可通过 `openvpn-admin -preflight` 在发布前预检）：

1. `APP_BASE_URL` 必须以 `https://` 开头；
2. `SESSION_SECRET` 长度必须不少于 32 字符且不得使用示例占位值；
3. `INIT_ADMIN_PASSWORD` 长度不少于 8 字符且不得使用 `admin` / `admin123456` / `change-me-now`；
4. `TRUST_PROXY` 必须显式开启（置于受信任的 TLS 反向代理之后）。

## 5. 启动、健康检查与配置生效

```bash
# 启动默认一体化栈
docker compose -f deployments/docker-compose.yml up -d --build

# 查看容器健康状态（内部调用 openvpn-admin -healthcheck 探针）
docker compose -f deployments/docker-compose.yml ps

# 在 Web 控制台修改并应用 server.conf 后重启 OpenVPN 容器使其生效
docker compose -f deployments/docker-compose.yml restart openvpn
```

## 6. 备份与升级建议

需纳入定期备份的核心资产：

- **数据库**：SQLite 模式下备份 `app_data` 卷中的 `app.db`；MySQL 5.7 模式下使用 `mysqldump --single-transaction openvpn_admin`；
- **OpenVPN PKI 资产**：备份 `openvpn_server` 卷中的 `ca.crt`、`server.crt`、`server.key`、`tls-crypt.key` 与 `server.conf`。

滚动升级：

```bash
docker compose -f deployments/docker-compose.yml pull
docker compose -f deployments/docker-compose.yml up -d
```
