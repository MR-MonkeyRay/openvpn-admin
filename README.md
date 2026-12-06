# OpenVPN Admin

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI & Release](https://github.com/MR-MonkeyRay/openvpn-admin/actions/workflows/ci.yml/badge.svg)](https://github.com/MR-MonkeyRay/openvpn-admin/actions/workflows/ci.yml)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8.svg)](go.mod)

**OpenVPN Admin** 是一个基于 **Go 1.27（纯 Go 零 CGO 静态编译）** 重写构建的轻量级企业/团队级 OpenVPN 管理控制台与统一身份认证系统，原生支持 **SQLite** 与 **MySQL 5.7+** 双关系型数据库后端。

[核心特性](#核心特性) · [系统架构与目录](#系统架构与目录结构) · [快速部署](#快速部署) · [双数据库配置](#双数据库支持sqlite-与-mysql-57) · [开发与测试](#本地开发与测试) · [版本与流水线](#版本管理与-cicd-流水线) · [文档索引](#文档索引) · [开源协议](#开源协议)

## 核心特性

- **零外部运行时依赖的单二进制架构**：采用 Go `embed.FS` 将服务端 HTML5 控制台模板与静态资源内嵌编译，搭配独立静态认证器 `openvpn-auth-verify`，无需在 OpenVPN 容器内安装 Node.js 或外部解释器，原生支持 `linux/amd64` 与 `linux/arm64` 多架构及只读根文件系统（`read_only: true`、`USER 1000:1000`）。
- **纯 GHCR 官方镜像与相对目录自包含部署**：`deployments/` 下的编排文件直接拉取推送至 GitHub Container Registry（`ghcr.io/mr-monkeyray/*`）的多架构镜像，无需在生产机执行本地 `build`；所有持久化数据与配置统一挂载在 `deployments/` 相对目录下，完全不使用 Docker 命名数据卷（`volumes`）。
- **原生 SQLite 与 MySQL 5.7+ 双数据库引擎**：
  - 默认内置纯 Go `SQLite`（WAL 日志、事务串行化），单机零依赖开箱即用；
  - 完整兼容 **MySQL 5.7+**（遵循 `utf8mb4` 767 字节安全索引前缀、`ROW_FORMAT=DYNAMIC`、`STRICT_TRANS_TABLES,NO_ZERO_DATE` 严格模式、`mysql_native_password` 认证及 `ON DUPLICATE KEY UPDATE col = VALUES(col)` 幂等语法）。
- **统一高强度凭据与只读认证快照**：Web 门户与 OpenVPN `auth-user-pass-verify (via-file)` 共享 Argon2id 密码哈希；不论主库选用 SQLite 还是 MySQL 5.7，均可自动实时维护只读 `auth-cache.db` 快照或直连 MySQL 5.7 校验。
- **安全的配置生命周期与实时管控**：支持在线编辑 `server.conf`、危险脚本钩子拦截、LCS 逐行 Diff 预览、原子文件替换与历史版本一键回滚；支持解析 OpenVPN 状态日志（v1/v2/v3）并通过 Unix 管理套接字实时查询会话与定向踢线。
- **内联证书 `.ovpn` 与 `.zip` 客户端自助分发**：普通用户可登录自助门户轮换个人密码，并按需导出内联 `<ca>` / `<tls-crypt>` 的单文件 `.ovpn` 或完整 `.zip` 连接归档包。

## 系统架构与目录结构

系统遵循 Go 官方工程分层与 **Google Style Guide**（Go / Shell / HTML-CSS-JS）规范组织：

```text
openvpn-admin/
├── .github/workflows/ci.yml       # 区分 main 与非 main 分支的持续集成与幂等发版流水线
├── build/
│   ├── build.sh                   # Google Shell Style 统一编译、跨架构打包与镜像构建脚本
│   └── package/
│       ├── Dockerfile.admin       # 多架构非特权 openvpn-admin 管理端镜像 (Alpine 3.24)
│       └── Dockerfile.openvpn     # 多架构 OpenVPN 2.6 + Easy-RSA 3 + 静态认证器镜像
├── cmd/
│   ├── openvpn-admin/             # Web 控制台与 REST 服务主入口 (-config/-preflight/-healthcheck)
│   └── openvpn-auth-verify/       # OpenVPN via-file 静态外部认证器 (标准 sysexits 退出码)
├── deployments/                   # 自包含纯部署目录（直接拉取 GHCR 镜像，相对目录挂载，零命名卷）
│   ├── configs/config.example.yaml# 严格 KnownFields 与非 null 校验的中文注释配置模板
│   ├── docker-compose.yml         # 默认一体化部署编排（含可选 --profile mysql 启动 MySQL 5.7）
│   ├── docker-compose.host.yml    # 宿主机已有 OpenVPN 场景的独立管理面板编排
│   └── openvpn/                   # OpenVPN 容器 PKI 自动初始化与认证器包装脚本
├── docs/
│   ├── api.md                     # RESTful JSON API 接口参考手册
│   ├── deploy.md                  # 生产部署、MySQL 5.7 接入与反向代理加固指南
│   └── openvpn-auth-script.md     # OpenVPN 认证器协议、双数据源与退出码说明
├── internal/
│   ├── authcache/                 # 只读 SQLite 认证快照同步与双源凭据校验器
│   ├── config/                    # YAML + 环境变量双轨配置加载与生产安全预检
│   ├── crypto/                    # Argon2id 哈希、HMAC-SHA256 签名与恒定时间比对
│   ├── handler/                   # HTTP 安全头、持久化会话、CSRF、限流与 Web/API 控制器
│   ├── model/                     # 领域实体、状态枚举与错误契约定义
│   ├── openvpn/                   # server.conf 解析/校验/Diff、.ovpn/.zip 构建与管理套接字客户端
│   ├── service/                   # 用户生命周期、配置版本回滚、客户端导出与审计编排
│   ├── store/                     # Store 接口、SQLite 与 MySQL 5.7 兼容方言实现及迁移
│   ├── version/                   # 编译期 -ldflags 版本元数据注入与查询
│   └── web/                       # embed.FS 嵌入式 HTML5 模板与静态样式脚本
├── scripts/
│   ├── mysql57-init.sql           # MySQL 5.7 建库、字符集与最小权限账号初始化脚本
│   └── openvpn-admin-wrapper.sh   # 宿主机 systemd / openvpn --test-parse 受控包装脚本
├── .env.example                   # 环境变量覆盖示例
├── Makefile                       # 代码格式化校验、静态检查、测试与构建快捷入口
└── VERSION                        # 语义化版本管理文件（单一事实源，当前 v0.2.1）
```

## 快速部署

`deployments/docker-compose.yml` 直接拉取 GitHub Container Registry 官方镜像（`ghcr.io/mr-monkeyray/openvpn-admin` 与 `ghcr.io/mr-monkeyray/openvpn-admin-openvpn`），无需本地编译，所有数据文件均存放在 `deployments/data/` 相对目录中：

### 模式一：默认一体化 Docker 部署（内置 SQLite）

```bash
cd deployments
mkdir -p data/admin data/logs data/openvpn/server data/openvpn/scripts data/openvpn/run
cp configs/config.example.yaml configs/config.yaml

# 1. 编辑 configs/config.yaml 修改 base_url、session_secret、bootstrap_admin_password 与 public_host
# 2. 授权非特权容器（1000:1000）写权限：
chown -R 1000:1000 data/admin data/logs

# 3. 拉取 GHCR 最新镜像并后台启动服务
docker compose up -d openvpn openvpn-admin
```

### 模式二：一体化部署 + 容器化 MySQL 5.7

```bash
cd deployments
mkdir -p data/admin data/logs data/mysql data/openvpn/server data/openvpn/scripts data/openvpn/run
cp configs/config.example.yaml configs/config.yaml
chown -R 1000:1000 data/admin data/logs

# 在 configs/config.yaml 中将 database.driver 改为 "mysql"，host 设为 "mysql" 并填入对应密码
docker compose --profile mysql up -d
```

### 模式三：宿主机已有 OpenVPN 模式

若宿主机已通过 `systemd` 运行 OpenVPN，仅需拉取管理面板镜像并挂载本地相对数据目录与宿主机 OpenVPN 目录：

```bash
cd deployments
mkdir -p data/admin data/logs
cp configs/config.example.yaml configs/config.yaml
chown -R 1000:1000 data/admin data/logs

docker compose -f docker-compose.host.yml up -d
```

## 双数据库支持（SQLite 与 MySQL 5.7）

项目在 `internal/store` 层通过统一 `Store` 接口支持两类数据库：

| 特性维度 | SQLite (`driver: "sqlite"`) | MySQL 5.7+ (`driver: "mysql"`) |
| :--- | :--- | :--- |
| **驱动实现** | `modernc.org/sqlite`（纯 Go，零 CGO） | `github.com/go-sql-driver/mysql`（纯 Go） |
| **适用场景** | 单机轻量化部署、边缘网关节点 | 集中式持久化、标准化数据库运维与备份体系 |
| **字符集与索引兼容** | UTF-8 + WAL 日志模式 | `utf8mb4_unicode_ci` + `ROW_FORMAT=DYNAMIC` + 索引键 `<= 512B`（严格低于 767B 限制） |
| **外部库初始化** | 自动在 `./data/admin/` 下创建库文件 | 参考 `scripts/mysql57-init.sql` 创建库与最小权限账号，表结构由服务启动自动幂等迁移 |

注意：`deployments/configs/config.yaml` 禁止显式填写 `null` 值，无需覆盖的可选项请保持注释状态。

## 本地开发与测试

### 环境要求

- Go `1.27+`
- GNU Make、Bash（可选 `shellcheck` 与本地 MySQL 5.7 / MariaDB 用于实时集成测试）

### 常用命令

```bash
# 代码格式化与静态规范检查（gofmt -s、go vet、Shell 语法校验）
make lint

# 运行全套单元测试（若设置 TEST_MYSQL_DSN 将同时执行真实 MySQL 5.7 契约集成测试）
make test

# 编译本地双二进制产物至 ./bin/{openvpn-admin,openvpn-auth-verify}
make build

# 执行生产环境配置预检
./bin/openvpn-admin -config deployments/configs/config.example.yaml -preflight

# 构建 linux/amd64 与 linux/arm64 发行归档包及 SHA256SUMS.txt 至 ./dist/
make package
```

## 版本管理与 CI/CD 流水线

- **版本单一事实源**：根目录 [`VERSION`](VERSION) 文件维护当前语义化版本号（如 `v0.2.1`），在二进制构建 `-ldflags`、Docker OCI 镜像标签及 GitHub Release 中自动同步。
- **GitHub Actions 流水线（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）**：
  1. **非 `main` 分支及 Pull Request（如 `develop`、`feature/*`）**：仅运行 `check-and-test` 基础质量门禁（校验 `VERSION` 格式、`gofmt -s`、`go vet`、`shellcheck`、拉起真实 `mysql:5.7` 服务容器运行 SQLite + MySQL 5.7 双库单元/集成测试，以及双二进制编译冒烟测试），不触发打标或制品推送。
  2. **`main` 分支**：在 `check-and-test` 全部通过后运行 `release-and-publish`，自动幂等检查远端是否已存在对应 `VERSION` 的 Git Tag、GitHub Release 归档包以及 GHCR 多架构镜像（`ghcr.io/mr-monkeyray/openvpn-admin` 与 `ghcr.io/mr-monkeyray/openvpn-admin-openvpn`）：
     - **若尚未打 Tag 或制品缺失**：自动编译 `linux/amd64` 与 `linux/arm64` 发行归档包、构建推送多架构 GHCR 容器镜像、创建推送 `vX.Y.Z` Git Tag 并发布 GitHub Release；
     - **若 Tag 与全部制品均已存在**：直接跳过重复构建并安全 **Pass**。

## 文档索引

- [部署与运维指南 (`docs/deploy.md`)](docs/deploy.md)
- [REST API 接口手册 (`docs/api.md`)](docs/api.md)
- [OpenVPN 认证器接入说明 (`docs/openvpn-auth-script.md`)](docs/openvpn-auth-script.md)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源发布。
