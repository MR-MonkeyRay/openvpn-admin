# OpenVPN Admin

[![CI & Release](https://github.com/MR-MonkeyRay/openvpn-admin/actions/workflows/ci.yml/badge.svg)](https://github.com/MR-MonkeyRay/openvpn-admin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MR-MonkeyRay/openvpn-admin)](https://github.com/MR-MonkeyRay/openvpn-admin/releases)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8.svg)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

OpenVPN Admin 是基于纯 Go（零 CGO 静态编译）构建的轻量级 OpenVPN 管理控制台与统一认证服务，集成服务端渲染 Web 控制台、版本化 REST API 与独立认证器 `openvpn-auth-verify`。无需逐一签发客户端证书，即可基于 **SQLite** 或 **MySQL 5.7+** 完成团队账号管控、内联 `.ovpn` 分发、`server.conf` 版本回滚与在线会话治理。

[核心能力](#核心能力) · [快速开始](#快速开始) · [安装与部署](#安装与部署) · [配置与 CLI](#配置与-cli) · [系统架构](#系统架构) · [适用边界与限制](#适用边界与限制) · [开发与贡献](#开发与贡献) · [文档与支持](#文档与支持) · [开源协议](#开源协议)

## 核心能力

- **零外部运行时单二进制**：通过 `embed.FS` 内嵌 HTML 模板与静态资源，搭配独立静态认证器 `openvpn-auth-verify`，原生支持 `linux/amd64`、`linux/arm64` 及只读根文件系统（`USER 1000:1000`、`read_only: true`）。
- **统一 Argon2id 凭据与只读快照**：Web 控制台与 OpenVPN `auth-user-pass-verify (via-file)` 共享 Argon2id（64 MiB / 3 轮）密码哈希；自动维护 `journal_mode=DELETE` 的 `auth-cache.db` 快照供容器 `:ro` 只读挂载，亦支持直连 MySQL 5.7+ 验密。
- **受控 `server.conf` 编排与回滚**：结构化配置监听端口、子网、推送路由、DNS 与加密套件，内置 11 项危险脚本钩子黑名单校验、逐行 LCS Diff 预览、原子文件替换与最多 `N` 个历史版本回滚。
- **实时在线会话监控与踢线**：优先连接 OpenVPN Unix 管理套接字（不可达时自动回退解析 `status.log` v1/v2/v3）采集连接与吞吐指标，支持按用户名下发 `kill` 指令断开隧道。
- **客户端配置自助分发**：支持导出内联 `<ca>` 与 `<tls-crypt>` / `<tls-auth>` 的单文件 `.ovpn` 或含说明文档的 `.zip` 归档包；普通成员可登录 `/me/profile` 自助下载配置并轮换密码。
- **SQLite 与 MySQL 5.7+ 双引擎**：默认内置纯 Go SQLite（WAL 模式）；MySQL 方言遵循 `utf8mb4_unicode_ci`、`ROW_FORMAT=DYNAMIC` 与索引列 `<= 512B`（低于 InnoDB 767B 限制），启动时自动执行幂等建表迁移。

## 快速开始

前置要求：Linux 宿主机（已启用 `/dev/net/tun` 内核设备）、Docker Engine 24+ 与 Docker Compose v2。

以下命令拉取 GHCR 官方多架构镜像，以内置 SQLite 启动完整 OpenVPN 服务端与管理面板（数据统一保存在 `deployments/data/` 相对目录）：

```bash
git clone https://github.com/MR-MonkeyRay/openvpn-admin.git
cd openvpn-admin/deployments

mkdir -p data/admin data/logs data/openvpn/server data/openvpn/scripts data/openvpn/run
cp configs/config.example.yaml configs/config.yaml

# 本地 HTTP 快速验证可切为 development 模式；生产上线请保持 production 并配置 HTTPS 反向代理
sed -i 's/^environment: "production"/environment: "development"/' configs/config.yaml
sed -i 's|https://vpn-admin.example.com|http://127.0.0.1:3000|' configs/config.yaml
chown -R 1000:1000 data/admin data/logs

docker compose up -d openvpn openvpn-admin
curl -fsS http://127.0.0.1:3000/healthz
```

预期健康检查输出：

```json
{"commit":"030f3daf010f","database":"sqlite","service":"openvpn-admin","status":"ok","version":"v0.2.1"}
```

浏览器访问 `http://127.0.0.1:3000`，使用 `configs/config.yaml` 中的初始管理员账号（默认示例为 `admin` / `ChangeMeStrongAdmin!2026`）登录并立即修改密码。生产 HTTPS 加固步骤详见 [部署与运维指南](docs/deploy.md)。

## 安装与部署

### 1. Docker Compose 部署（推荐）

`deployments/` 目录自包含所有编排配置，直接拉取 `ghcr.io/mr-monkeyray/openvpn-admin` 与 `ghcr.io/mr-monkeyray/openvpn-admin-openvpn` 镜像，无需本地构建：

- **默认一体化（SQLite）**：按上方[快速开始](#快速开始)执行 `docker compose up -d openvpn openvpn-admin`。
- **一体化 + 容器化 MySQL 5.7**：创建 `mkdir -p deployments/data/mysql`，将 `configs/config.yaml` 中 `database.driver` 改为 `"mysql"`、`database.mysql.host` 改为 `"mysql"`，执行：
  ```bash
  cd deployments && docker compose --profile mysql up -d
  ```
- **接入宿主机已有 OpenVPN**：仅启动管理面板容器，挂载宿主机 `/etc/openvpn/server`、`/etc/openvpn/scripts`、`/run/openvpn` 与 `/usr/local/bin/openvpn-admin-wrapper:ro`（宿主机认证器部署详见 [`docs/deploy.md`](docs/deploy.md#24-形态三宿主机已有-openvpndocker-composehostyml)）：
  ```bash
  cd deployments
  sudo install -m 0755 ../scripts/openvpn-admin-wrapper.sh /usr/local/bin/openvpn-admin-wrapper
  mkdir -p data/admin data/logs && chown -R 1000:1000 data/admin data/logs
  cp configs/config.example.yaml configs/config.yaml
  docker compose -f docker-compose.host.yml up -d
  ```

### 2. 预编译二进制归档包

从 [GitHub Releases](https://github.com/MR-MonkeyRay/openvpn-admin/releases) 下载对应架构归档包（支持 `linux-amd64` 与 `linux-arm64`）并校验 SHA-256：

```bash
VERSION=v0.2.1
ARCH=amd64 # 或 arm64
curl -fLO "https://github.com/MR-MonkeyRay/openvpn-admin/releases/download/${VERSION}/openvpn-admin-${VERSION}-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/MR-MonkeyRay/openvpn-admin/releases/download/${VERSION}/SHA256SUMS.txt"
grep "openvpn-admin-${VERSION}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

tar -xzf "openvpn-admin-${VERSION}-linux-${ARCH}.tar.gz"
./openvpn-admin-${VERSION}-linux-${ARCH}/bin/openvpn-admin -version
```

### 3. 源码编译

需要 Go `1.27+`、GNU Make 与 Bash：

```bash
git clone https://github.com/MR-MonkeyRay/openvpn-admin.git
cd openvpn-admin
make build
./bin/openvpn-admin -version
# 输出示例：openvpn-admin v0.2.1 (commit=030f3daf010f, built=2026-12-06T17:10:00Z, go=go1.27.4, platform=linux/amd64)
```

## 配置与 CLI

### 配置加载规则

配置优先级从低到高为：**内置默认值 → YAML 配置文件 → 进程环境变量**（空白环境变量忽略）。YAML 解析器强制开启 `KnownFields(true)` 且**禁止显式使用 `null`、`~` 或空值**，无需覆盖的可选键请保持注释状态。全量 49 项 YAML 参数与环境变量对照表见 [`docs/deploy.md`](docs/deploy.md#4-配置参数与环境变量全集)。

### CLI 命令行参数

`openvpn-admin` 主服务支持以下运行模式：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-config <path>` | 自动探测 `/etc/openvpn-admin/config.yaml` 或 `deployments/configs/config.yaml` | 指定 YAML 配置文件路径；为空时仅使用默认值与环境变量 |
| `-version` | `false` | 输出版本、Git Commit、构建时间与平台信息后退出 |
| `-preflight` | `false` | 校验 YAML 语法、环境变量覆盖与生产安全基线，输出 `preflight ok` 后退出 |
| `-migrate-only` | `false` | 执行数据库幂等迁移、初始管理员引导与 `auth-cache.db` 对账后退出 |
| `-healthcheck` | `false` | 请求本地 `/healthz` 接口校验 HTTP `200` 与 `status=="ok"`，供容器探针调用 |
| `-healthcheck-url <url>` | 环境变量 `HEALTHCHECK_URL` 或 `http://127.0.0.1:<port>/healthz` | 覆盖 `-healthcheck` 的探测目标地址 |

`openvpn-auth-verify` 外部认证器（位置参数为 OpenVPN 传入的两行凭据临时文件路径）：

```bash
openvpn-auth-verify [-driver sqlite|mysql] [-cache-path /var/lib/openvpn-admin/auth-cache.db] [-mysql-dsn <dsn>] <credentials_file>
```

返回退出码：`0`（通过）、`1`（凭据无效/禁用/过期）、`64`（参数或用法错误）、`70`（缓存库不可读或数据库故障）。详见 [`docs/openvpn-auth-script.md`](docs/openvpn-auth-script.md)。

### REST API 调用示例

所有写接口均强制校验持久化会话 Cookie 与 CSRF 令牌（基准路径 `/api/v1`，兼容 `/api`）：

```bash
# 1. 获取预登录 CSRF Token 与签名 Cookie
CSRF=$(curl -fsS -c cookies.txt http://127.0.0.1:3000/api/v1/auth/csrf | jq -r '.csrfToken')

# 2. 登录并获取会话绑定的新 CSRF Token
SESSION_CSRF=$(curl -fsS -b cookies.txt -c cookies.txt \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: ${CSRF}" \
  -d '{"username":"admin","password":"ChangeMeStrongAdmin!2026"}' \
  http://127.0.0.1:3000/api/v1/auth/login | jq -r '.csrfToken')

# 3. 查询当前在线 VPN 会话
curl -fsS -b cookies.txt http://127.0.0.1:3000/api/v1/openvpn/sessions
# 输出示例：{"ok":true,"sessions":[],"state":"running"}
```

完整接口参数、状态码与错误码字典见 [`docs/api.md`](docs/api.md)。

## 系统架构

```mermaid
graph LR
    Browser["浏览器 / API 客户端"] -->|"HTTPS"| Proxy["反向代理"]
    Proxy -->|"HTTP :3000"| Admin["openvpn-admin (UID 1000)"]
    Admin -->|"读写"| DB[("SQLite app.db / MySQL 5.7+")]
    Admin -->|"原子同步"| Cache[("auth-cache.db 快照")]
    Admin -->|"原子写入 / Unix Socket"| OvpnFiles["server.conf & management.sock"]
    Client["OpenVPN 客户端"] -->|"1194/udp"| Ovpn["OpenVPN Daemon"]
    Ovpn -->|"via-file"| Verify["openvpn-auth-verify"]
    Verify -->|"只读挂载 :ro"| Cache
    Verify -.->|"可选直连只读"| DB
```

```text
openvpn-admin/
├── .github/workflows/ci.yml        # CI 测试门禁与 main 分支幂等自动发版流水线
├── build/
│   ├── build.sh                    # 静态编译、Linux 多架构归档打包与本地镜像构建脚本
│   └── package/Dockerfile.{admin,openvpn}
├── cmd/
│   ├── openvpn-admin/              # Web 控制台与 REST API 服务入口
│   └── openvpn-auth-verify/        # OpenVPN auth-user-pass-verify 静态认证器入口
├── deployments/                    # 自包含 Compose 编排（拉取 GHCR 镜像，纯相对路径挂载）
│   ├── configs/config.example.yaml # 服务端配置模板
│   ├── docker-compose.yml          # 一体化编排（可选 --profile mysql）
│   ├── docker-compose.host.yml     # 宿主机已有 OpenVPN 场景的管理面板编排
│   └── openvpn/                    # 容器 PKI 自动初始化入口与 auth_verify 包装脚本
├── docs/                           # 部署运维、REST API 与认证器技术文档
├── internal/                       # 核心业务包（config/crypto/authcache/openvpn/store/service/handler/web）
├── scripts/                        # MySQL 5.7 初始化 SQL 与宿主机 systemd 包装脚本
├── .env.example                    # Compose 插值变量与二进制环境变量覆盖示例
├── Makefile                        # 格式化、静态检查、测试与构建入口
└── VERSION                         # 语义化版本号文件（当前 v0.2.1）
```

## 适用边界与限制

- **纯账号密码客户端认证模型**：受管配置固定启用 `verify-client-cert none`、`username-as-common-name` 与 `auth-user-pass-verify ... via-file`（传输层仍强制校验服务端 CA 证书与 `tls-crypt` / `tls-auth` 密钥），不提供客户端个人 X.509 证书签发或 CRL 吊销管理。
- **配置落盘不自动重启守护进程**：在 Web 控制台或 API 执行 `save`、`apply` 或 `rollback` 仅原子更新 `server.conf` 并记录版本，不会自动重启 OpenVPN 进程（避免意外中断在线隧道），需运维人员择机执行 `docker compose restart openvpn` 或宿主机 `openvpn-admin-wrapper restart-service`。
- **单实例控制面设计**：单个 `openvpn-admin` 实例对应单个 `server.conf` 与管理套接字，且登录限流采用进程内内存令牌桶，不支持多副本无状态水平扩展。
- **运行平台限制**：官方二进制与容器镜像仅面向 Linux（`amd64` / `arm64`）；OpenVPN 容器需宿主机提供 `/dev/net/tun` 与 `NET_ADMIN` 权限（容器化 `mysql:5.7` 镜像在 ARM64 主机上需通过 QEMU 运行 `linux/amd64` 或改用外部数据库）。

## 开发与贡献

本地验证与构建命令（要求 Go `1.27+`，建议安装 `shellcheck`）：

```bash
make lint        # gofmt -s、go vet 与 Shell 语法检查
make test        # 运行全套单元测试（设置 TEST_MYSQL_DSN 可同时运行 MySQL 5.7 集成测试）
make preflight   # 编译二进制并对 config.example.yaml 执行配置预检
make package     # 生成 dist/ 下的 linux-amd64/arm64 tar.gz 发行包与 SHA256SUMS.txt
```

CI 与发版约定（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）：
- 非 `main` 分支及 PR 仅执行 `check-and-test`（`VERSION` 校验、`make lint`、`shellcheck`、SQLite + 真实 `mysql:5.7` 服务容器集成测试与编译冒烟检查）。
- 合并至 `main` 分支后，流水线幂等检查当前 [`VERSION`](VERSION) 对应的 Git Tag、GitHub Release 归档包与 GHCR 多架构镜像；缺失时自动打标发布，已存在时直接跳过通过。

欢迎提交 Issue 或向 `develop` 分支发起 Pull Request；提交前请确保 `make lint && make test` 全部通过，并使用英文 Conventional Commits 编写提交说明。

## 文档与支持

- [部署与运维指南 (`docs/deploy.md`)](docs/deploy.md) — 目录权限、全量配置与环境变量表、MySQL 5.7 接入、HTTPS 反向代理与备份排障
- [REST API 参考手册 (`docs/api.md`)](docs/api.md) — 会话/CSRF 契约、24 个接口请求响应结构、数据模型与错误码矩阵
- [OpenVPN 认证器说明 (`docs/openvpn-auth-script.md`)](docs/openvpn-auth-script.md) — `via-file` 协议、`auth-cache.db` 只读快照机制与退出码排查
- 问题反馈与版本下载：[GitHub Issues](https://github.com/MR-MonkeyRay/openvpn-admin/issues) · [GitHub Releases](https://github.com/MR-MonkeyRay/openvpn-admin/releases)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源发布。
