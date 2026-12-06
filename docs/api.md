# OpenVPN Admin REST API 参考手册

`openvpn-admin` 同时提供服务端渲染 Web 控制台与 JSON REST API。所有 REST 接口挂载在基准路径 `/api/v1` 下，并对称提供 `/api` 兼容别名路径（例如 `/api/v1/users` 与 `/api/users` 行为完全一致）。

## 1. 协议约定、会话与 CSRF 机制

### 1.1 请求与响应通则

- **数据格式**：请求体与响应体（文件下载流除外）均为 UTF-8 JSON（`Content-Type: application/json; charset=utf-8`）。
- **请求体上限**：通过鉴权与 CSRF 中间件后，JSON 请求体最大限制为 **1 MiB**（`1048576` 字节），超限或语法非法返回 `400` `{"ok":false,"reason":"INVALID_JSON"}`。
- **未知路径兜底**：任何未匹配的 `/api` 或 `/api/*` 路径统一返回 `404` `{"ok":false,"reason":"NOT_FOUND"}`。
- **安全响应头**：全站固定返回 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 与 `Content-Security-Policy`；当配置 `server.base_url` 以 `https://` 开头时额外返回 `Strict-Transport-Security: max-age=15552000; includeSubDomains`。

### 1.2 Cookie 与持久化会话

所有 Cookie 值均使用 `security.session_secret` 进行 `HMAC-SHA256` 签名（格式 `<payload>.<hex_mac>`），固定携带 `Path=/`、`HttpOnly`、`SameSite=Lax`；`Secure` 属性**仅在 `server.base_url` 以 `https://` 开头时启用**：

| Cookie 名称 | 生命周期 | 用途 |
| :--- | :--- | :--- |
| `<session_cookie_name>`（默认 `openvpn_admin.sid`） | `security.session_ttl`（默认 `12h`） | 保存服务端 `sessions` 表会话 ID；账号被禁用、软删除或修改/重置密码时立即在服务端吊销 |
| `<session_cookie_name>.csrf`（默认 `openvpn_admin.sid.csrf`） | `3600s`（1 小时） | 未登录状态下的匿名预登录 CSRF 签名令牌；已登录请求忽略该 Cookie，强制比对当前服务端会话绑定的 `csrfToken` |

### 1.3 CSRF 校验优先级

所有状态变更接口（`POST` / `PATCH` / `DELETE`）先执行登录态与角色鉴权（未登录返回 `401 AUTH_REQUIRED`，权限不足返回 `403 FORBIDDEN`），再执行恒定时间 CSRF 比对，按以下优先级短路取值：

1. **HTTP 请求头 `X-CSRF-Token`**（推荐）：若非空，直接与期望令牌比对并返回结果（若不匹配直接返回 `403 CSRF_INVALID`，不再回退读取请求体）。
2. **JSON 请求体字段**：当 `Content-Type` 包含 `application/json` 且未传 `X-CSRF-Token` 头时，读取最多 1 MiB 请求体解析顶层字段 `csrfToken`（为空则读取 `_csrf`；此时若 JSON 语法非法或超 1 MiB 截断将直接返回 `403 CSRF_INVALID`）。
3. **表单/查询参数**：其他 `Content-Type` 读取表单字段 `csrfToken`（为空则读取 `_csrf`）。

### 1.4 标准认证调用流程

```bash
# 1. 获取匿名预登录 CSRF Token
CSRF=$(curl -fsS -c cookies.txt https://vpn-admin.example.com/api/v1/auth/csrf | jq -r '.csrfToken')

# 2. 登录获取会话 Cookie 与会话级 csrfToken
SESSION_CSRF=$(curl -fsS -b cookies.txt -c cookies.txt \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: ${CSRF}" \
  -d '{"username":"admin","password":"YourStrongPassword"}' \
  https://vpn-admin.example.com/api/v1/auth/login | jq -r '.csrfToken')

# 3. 携带会话 Cookie 与会话级 X-CSRF-Token 调用管理写接口
curl -fsS -b cookies.txt \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: ${SESSION_CSRF}" \
  -d '{"username":"alice","password":"AliceStrongPass!","role":"user","displayName":"Alice"}' \
  https://vpn-admin.example.com/api/v1/users
```

## 2. 接口端点总览

### 2.1 健康检查探针

| 方法 | 路径 | 权限 | CSRF | 成功状态码与响应 |
| :--- | :--- | :--- | :---: | :--- |
| `GET` | `/healthz`（别名 `/health`） | 公开 | 否 | `200` `{"status":"ok","service":"openvpn-admin","version":"v0.2.1","commit":"...","database":"sqlite"\|"mysql"}`；数据库不可达返回 `503` `{"status":"degraded","service":"openvpn-admin","error":"database unreachable"}` |

### 2.2 认证与个人凭据

| 方法 | 路径 | 权限 | CSRF | 请求体与行为说明 | 成功响应 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `GET` | `/api/v1/auth/csrf` | 公开 | 否 | 已登录返回当前会话 `csrfToken`；未登录签发 `.csrf` Cookie 并返回令牌 | `200` `{"csrfToken":"<48-hex>"}` |
| `POST` | `/api/v1/auth/login` | 公开 | **是** | `{"username":"...","password":"..."}`；通过 CSRF 校验后受单 IP 令牌桶限流保护（默认 `2.0` rps / 突发 `10`） | `200` `{"ok":true,"user":User,"csrfToken":"<48-hex>"}`（下发会话 Cookie） |
| `POST` | `/api/v1/auth/logout` | 公开 | **是** | 无需请求体；若携带有效会话则从数据库删除会话记录，并清空会话 Cookie | `200` `{"ok":true}` |
| `GET` | `/api/v1/auth/me` | 登录态 | 否 | 返回当前登录账号详情（不含密码哈希） | `200` `{"ok":true,"user":User}` |
| `POST` | `/api/v1/auth/password` | 登录态 | **是** | `{"currentPassword":"...","newPassword":"..."}`（`newPassword` 长度 6–256 字节）；成功后**吊销该用户全部会话并清除当前 Cookie**，需重新登录 | `200` `{"ok":true}` |

### 2.3 用户生命周期管理

用户名创建后不可修改，必须匹配正则 `^[a-zA-Z0-9][a-zA-Z0-9._@-]{1,63}$`（2–64 字符）；密码长度必须为 6–256 字节。

| 方法 | 路径 | 权限 | CSRF | 请求体与行为说明 | 成功响应 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `GET` | `/api/v1/users` | `admin` | 否 | 按创建时间倒序返回全部非 `deleted` 状态用户 | `200` `{"users":[User,...]}` |
| `POST` | `/api/v1/users` | `admin` | **是** | `{"username":"...","password":"...","role":"user"\|"admin","displayName":"...","note":"...","expiresAt":"RFC3339"\|null}`；`role` 空默认 `"user"`，`displayName` 空默认同 `username`，初始 `status` 固定为 `"active"`，重名返回 `409` | **`201`** `{"ok":true,"user":User}` |
| `PATCH` | `/api/v1/users/{id}` | `admin` | **是** | 部分更新：`{"displayName":*string,"role":*string,"status":*string,"note":*string,"expiresAt":"RFC3339"\|null,"clearExpires":bool,"password":string}`；清空到期时间传 `"clearExpires":true`；若 `password` 非空白或 `status` 非 `"active"` 将自动吊销该用户全部 Web 会话 | `200` `{"ok":true,"user":User}` |
| `DELETE` | `/api/v1/users/{id}` | `admin` | **是** | 软删除用户（置 `status="deleted"`），同步更新 `auth_cache` 并吊销全部活跃会话 | `200` `{"ok":true,"user":User}` |
| `POST` | `/api/v1/users/{id}/reset-password` | `admin` | **是** | `{"password":"..."}`（6–256 字节）；同步 `auth_cache` 并吊销该用户全部会话 | `200` `{"ok":true,"user":User}` |
| `POST` | `/api/v1/users/{id}/enable` | `admin` | **是** | 将用户状态设为 `"active"` 并同步 `auth_cache` | `200` `{"ok":true,"user":User}` |
| `POST` | `/api/v1/users/{id}/disable` | `admin` | **是** | 将用户状态设为 `"disabled"`、同步 `auth_cache` 并吊销全部会话 | `200` `{"ok":true,"user":User}` |

### 2.4 OpenVPN 服务配置与在线会话

`save`、`apply` 与 `rollback` 均通过同目录临时文件 + `rename` 原子写入磁盘 `server.conf`（权限 `0640`），并按 `openvpn.backup_retention_count`（默认 `20`）保留最新历史版本，但**不会自动重启 OpenVPN 进程**。

| 方法 | 路径 | 权限 | CSRF | 请求参数与行为说明 | 成功响应 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `GET` | `/api/v1/openvpn/config` | `admin` | 否 | 读取当前 `server.conf` 结构化表单及最近最多 20 条版本快照 | `200` `{"ok":true,"config":ConfigForm,"versions":[ConfigVersion,...]}` |
| `POST` | `/api/v1/openvpn/config/preview` | `admin` | **是** | 请求体为 `ConfigForm`；校验语法与钩子黑名单，计算保存前后的逐行 LCS Diff（仅预览，不写入磁盘 `server.conf` 与版本表） | `200` `{"ok":true,"preview":{"beforeText":"...","afterText":"...","diff":"..."}}` |
| `POST` | `/api/v1/openvpn/config/save` | `admin` | **是** | 请求体为 `ConfigForm`；校验后写入 `server.conf` 并新增草稿版本（`applied=false`） | **`201`** `{"ok":true,"diff":"...","version":ConfigVersion}` |
| `POST` | `/api/v1/openvpn/config/apply` | `admin` | **是** | 请求体为 `ConfigForm`；校验后写入 `server.conf` 并新增已应用版本（`applied=true`） | `200` `{"ok":true,"diff":"...","version":ConfigVersion}` |
| `POST` | `/api/v1/openvpn/config/rollback/{versionId}` | `admin` | **是** | 将指定 `versionId` 的配置全文原子写回 `server.conf`（不新增版本记录） | `200` `{"ok":true,"version":ConfigVersion}` |
| `GET` | `/api/v1/openvpn/sessions` | `admin` | 否 | 优先查询管理套接字，失败回退读取 `status.log`；`state` 为 `"running"` 或 `"standby"` | `200` `{"ok":true,"state":"running"\|"standby","sessions":[VPNSession,...]}` |
| `POST` | `/api/v1/openvpn/sessions/{username}/disconnect` | `admin` | **是** | 向管理套接字发送 `kill <username>`（仅保留 `[a-zA-Z0-9._@-]` 字符，过滤后为空返回 `500 INTERNAL_ERROR`）；当套接字未挂载或目标不在线时 `delivered` 返回 `false` | `200` `{"ok":true,"delivered":true\|false}` |

**`ConfigForm` 校验约束**：
- `bindAddress`：合法 IP（空默认 `"0.0.0.0"`）；`port`：`1..65535`（空默认 `"1194"`）；`protocol`：`udp` | `tcp` | `tcp-server` | `udp6` | `tcp6-server`（空默认 `"udp"`）。
- `network`（空默认 `"10.8.0.0 255.255.255.0"`）与逗号分隔的每条 `pushRoutes`：`<IPv4网络地址> <IPv4子网掩码>` 两段格式；`dnsServers`：逗号分隔的合法 IP 列表。
- `keepalive`：两个正整数（空默认 `"10 120"`）；`tlsMode`：`tls-crypt` | `tls-auth` | `none`（空默认 `"tls-crypt"`）；`auth` 空默认 `"SHA256"`；`dataCiphers` 为空时回退读取 `cipher`，仍为空则默认 `"AES-256-GCM:AES-128-GCM"`。
- `rawExtra` 严禁包含以下 **11 个**外部脚本/插件指令（不区分大小写）：`up`、`down`、`client-connect`、`client-disconnect`、`learn-address`、`auth-user-pass-verify`、`tls-verify`、`ipchange`、`route-up`、`route-pre-down`、`plugin`。

### 2.5 客户端配置导出与安全审计

| 方法 | 路径 | 权限 | CSRF | 请求参数与行为说明 | 成功响应 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `GET` | `/api/v1/profiles` | `admin` | 否 | 列出最近最多 50 条客户端配置包生成记录 | `200` `{"ok":true,"exports":[ProfileExport,...]}` |
| `POST` | `/api/v1/profiles/generate` | `admin` | **是** | `{"userId":"...","remote":"...","format":"inline_ovpn"\|"zip"}`；`remote` 留空回退 `openvpn.public_host` → `server.base_url` 主机名 → `"vpn.example.com"`，`format` 留空默认 `"inline_ovpn"` | **`201`** `{"ok":true,"profile":{"export":ProfileExport,"content":"..."}}`（`zip` 格式不含 `content` 文本字段） |
| `GET` | `/api/v1/profiles/{id}/download` | `admin` | 否 | 返回带 `Content-Disposition: attachment` 的附件流（`application/x-openvpn-profile; charset=utf-8` 或 `application/zip`），同时原子更新导出记录 `downloadedAt` 与所属用户 `lastProfileDownloadAt` | `200` 二进制流；记录或磁盘文件缺失返回 `404` `EXPORT_NOT_FOUND` |
| `GET` | `/api/v1/audit-logs` | `admin` | 否 | 可选查询参数 `?actionType=<string>`（如 `auth.login_failed`、`user.create`、`config.apply`），按时间倒序最多返回 100 条 | `200` `{"ok":true,"auditLogs":[AuditLog,...]}` |

## 3. 核心数据模型结构

- **`User`**：`id` (`string`), `username` (`string`), `role` (`"admin"` | `"user"`), `status` (`"active"` | `"disabled"` | `"deleted"`), `displayName` (`string`), `note` (`string`), `expiresAt` (`*string`), `lastWebLoginAt` (`*string`), `lastVpnLoginAt` (`*string`), `lastProfileDownloadAt` (`*string`), `createdAt` (`string`), `updatedAt` (`string`)。
- **`ConfigForm`**：`version`, `bindAddress`, `port`, `protocol`, `network`, `dnsServers`, `pushRoutes`, `redirectGateway` (`bool`), `dataCiphers`, `cipher` (`string, omitempty`), `auth`, `ccdPath`, `logPath`, `tlsMode`, `keepalive`, `rawExtra`。
- **`ConfigVersion`**：`id`, `versionNo` (`int`), `scope` (`"server"`), `contentText`, `diffSummary`, `createdBy`, `applied` (`bool`), `createdAt`。
- **`VPNSession`**：`username`, `commonName`, `remoteAddress`, `virtualAddress`, `bytesIn` (`uint64`), `bytesOut` (`uint64`), `connectedAt`。
- **`ProfileExport`**：`id`, `userId`, `username`, `format` (`"inline_ovpn"` | `"zip"`), `serverConfigVersionId` (`*string`), `artifactPath`, `artifactHash` (SHA-256), `createdBy`, `createdAt`, `downloadedAt` (`*string`)。
- **`AuditLog`**：`id`, `actorUserId` (`*string`), `actorUsername`, `actorRole`, `actionType`, `targetType`, `targetId` (`*string`), `summary`, `detailsJson`, `remoteAddr`, `createdAt`。

## 4. 错误码矩阵

除健康检查探针（`503`）外，所有 `/api/*` 错误响应均遵循 `{"ok": false, "reason": "<CODE>", "message": "<可选详情>"}` 结构（仅 `VALIDATION_ERROR`、`CONFLICT` 及业务资源不存在触发的 `NOT_FOUND` 附带 `message`）：

| HTTP 状态码 | `reason` 枚举值 | 触发条件 |
| :---: | :--- | :--- |
| `400` | `INVALID_JSON` | 请求体超过 1 MiB 或 JSON 反序列化失败 |
| `400` | `VALIDATION_ERROR` | 字段格式不合法、密码长度不合规或 `rawExtra` 含禁用钩子指令（附带 `message`） |
| `401` | `AUTH_REQUIRED` | 未携带有效登录会话 Cookie，或会话已过期/已被吊销 |
| `401` | `USER_NOT_FOUND` | 登录用户名不存在 |
| `401` | `INVALID_PASSWORD` | 登录密码错误，或修改个人密码时 `currentPassword` 错误 |
| `401` | `USER_DISABLED` / `USER_DELETED` | 登录账号处于停用或已软删除状态 |
| `401` | `USER_EXPIRED` | 登录账号已到达或超过 `expiresAt` UTC 到期时间 |
| `403` | `CSRF_INVALID` | 缺失或提供了无效的 CSRF 令牌 |
| `403` | `FORBIDDEN` | 当前登录角色为 `user`，无权访问 `admin` 接口 |
| `404` | `NOT_FOUND` | 未匹配的 API 路由，或目标用户/配置版本不存在 |
| `404` | `EXPORT_NOT_FOUND` | 客户端导出记录不存在，或磁盘上的导出文件已被移除 |
| `409` | `CONFLICT` | 创建用户时 `username` 已存在（含已软删除的同名记录） |
| `429` | `RATE_LIMITED` | 登录接口触发单 IP 令牌桶限流 |
| `500` | `INTERNAL_ERROR` | 数据库、磁盘 IO、缺失 PKI 证书文件或管理套接字通信异常 |
| `503` | —（`status: "degraded"`） | `/healthz` 或 `/health` 数据库探活失败 |
