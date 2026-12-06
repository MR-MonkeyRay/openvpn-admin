# OpenVPN Admin 部署与运维指南

本文档介绍 OpenVPN Admin 重构版（Go 1.27 单二进制架构）的生产部署形态、相对数据目录规划、SQLite / MySQL 5.7 数据库配置、反向代理安全加固与日常运维流程。

## 1. 部署设计原则与目录布局

`deployments/` 目录为完全自包含的生产部署目录（可直接随发行包分发或独立拷贝至目标主机运行），遵循两项核心原则：

1. **纯远端官方镜像（零本地 `build`）**：`docker-compose.yml` 与 `docker-compose.host.yml` 均直接拉取推送至 GitHub Container Registry 的官方多架构镜像（`ghcr.io/mr-monkeyray/openvpn-admin:latest` 与 `ghcr.io/mr-monkeyray/openvpn-admin-openvpn:latest`，配置 `pull_policy: always`），无需在目标服务器安装源码或构建环境。
2. **纯相对路径挂载（零 Docker 命名 `volumes`）**：所有配置文件、证书密钥、运行套接字、数据库文件与日志均挂载在 `deployments/` 下的相对子目录中，便于直观查看、权限审计与增量备份：

```text
deployments/
├── docker-compose.yml              # 默认一体化编排（openvpn + openvpn-admin，可选 --profile mysql）
├── docker-compose.host.yml         # 宿主机已有 OpenVPN 场景的仅管理面板编排
├── configs/
│   ├── config.example.yaml         # 配置模板
│   └── config.yaml                 # 实际运行配置文件（挂载为容器只读 :ro）
└── data/
    ├── admin/                      # 应用数据目录（app.db、auth-cache.db、exports/ 客户端配置包）
    ├── logs/                       # 管理端运行日志目录
    ├── mysql/                      # 可选容器化 MySQL 5.7 数据目录（仅 --profile mysql 使用）
    └── openvpn/
        ├── server/                 # server.conf、ca.crt、server.crt、server.key、tls-crypt.key、ccd/
        ├── scripts/                # 自动注入的 auth_verify 认证包装脚本
        └── run/                    # OpenVPN Unix 管理套接字 server-management.sock
```

## 2. 宿主机前置检查

一体化模式下需确认宿主机已启用 `tun` 内核模块并放通 VPN 监听端口（默认 `1194/udp`）：

```bash
ls -l /dev/net/tun || sudo modprobe tun
docker compose version
```

## 3. 初始化相对目录与配置

进入 `deployments/` 目录创建相对数据目录并复制配置文件：

```bash
cd deployments
mkdir -p data/admin data/logs data/openvpn/server data/openvpn/scripts data/openvpn/run
cp configs/config.example.yaml configs/config.yaml

# openvpn-admin 容器固定以非特权用户 1000:1000 运行，需确保应用数据与日志目录具备写权限：
chown -R 1000:1000 data/admin data/logs
```

> 注意：`openvpn` 容器启动入口（`docker-entrypoint.sh`）在保留服务端私钥 `server.key` 为严格 `0600 (root:root)` 权限的同时，会自动将 `data/openvpn/server`、`server.conf`、`tls-crypt.key` 与 `data/openvpn/run` 的属组设为 `1000`，从而让 `1000:1000` 运行的 `openvpn-admin` 在相对目录绑定挂载下安全读写 `server.conf` 并导出客户端配置包。

### 3.1 使用 SQLite（默认）

保持 `deployments/configs/config.yaml` 中默认配置即可：

```yaml
database:
  driver: "sqlite"
  sqlite:
    path: "/app/data/app.db"
    busy_timeout: 5s
```

### 3.2 使用外部或容器化 MySQL 5.7

- **接入外部 MySQL 5.7 实例**：先在目标 MySQL 5.7 上执行 `scripts/mysql57-init.sql` 创建 `utf8mb4_unicode_ci` 数据库与最小权限账号，随后在 `configs/config.yaml` 中设置 `database.driver: "mysql"` 并填入外部实例地址（宿主机数据库可填 `"host.docker.internal"`）。
- **启用内置容器化 MySQL 5.7**：创建 `mkdir -p data/mysql`，在 `configs/config.yaml` 中设置 `database.driver: "mysql"` 与 `database.mysql.host: "mysql"`，启动时附加 `--profile mysql`。

> YAML 配置解析器强制校验未知字段并禁止显式填写 `null` 值；不需要自定义的可选配置项请保持注释状态。

## 4. 生产环境安全基线

当 `environment: "production"` 时，服务启动前会强制校验以下条件（可通过 `docker compose run --rm openvpn-admin -config /etc/openvpn-admin/config.yaml -preflight` 预检）：

1. `server.base_url` 必须以 `https://` 开头；
2. `security.session_secret` 长度不少于 32 字符且非默认示例值；
3. `security.bootstrap_admin_password` 长度不少于 8 字符且非默认示例密码；
4. `server.trust_proxy` 必须设为 `true`（配合前置 HTTPS 反向代理透传 `X-Forwarded-For` / `X-Forwarded-Proto`）。

## 5. 启动、配置变更与滚动升级

```bash
# 在 deployments/ 目录下启动一体化服务（自动从 GHCR 拉取最新镜像）
docker compose up -d openvpn openvpn-admin

# 查看运行与健康检查状态
docker compose ps

# 在 Web 控制台修改并应用 server.conf 后重启 openvpn 容器使其生效
docker compose restart openvpn

# 滚动拉取新版本镜像并升级
docker compose pull
docker compose up -d
```

## 6. 备份说明

得益于纯相对目录设计，只需直接归档备份 `deployments/` 下的相对目录即可：

- `deployments/configs/config.yaml`
- `deployments/data/admin/`（SQLite 模式下包含 `app.db`、`auth-cache.db` 与 `exports/`；MySQL 5.7 模式下请额外对数据库执行 `mysqldump --single-transaction openvpn_admin`）
- `deployments/data/openvpn/server/`（包含 PKI 根证书、服务端证书私钥与 `server.conf`）
