# OpenVPN Admin REST API 参考手册

除嵌入式服务端渲染 Web 控制台外，`openvpn-admin` 提供完整的版本化 JSON REST API（基准路径 `/api/v1`，同时兼容无版本号别名路径 `/api`）。

## 1. 会话与 CSRF 认证机制

1. **获取预登录 CSRF 令牌**：调用 `GET /api/v1/auth/csrf`，服务端返回 `{"csrfToken": "<token>"}` 并下发 `HttpOnly` 签名 Cookie。
2. **执行登录**：调用 `POST /api/v1/auth/login`，在请求头携带 `X-CSRF-Token: <token>`，登录成功后服务端返回会话绑定的新 `csrfToken` 并设置持久化会话 Cookie（默认 `openvpn_admin.sid`）。
3. **写操作防护**：所有 `POST` / `PATCH` / `DELETE` 接口均强制校验会话 Cookie 与 `X-CSRF-Token` 请求头。

## 2. 端点总览

### 2.1 健康探针

| 方法 | 路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz`（及 `/health`） | 公开 | 返回服务状态、版本号、Git Commit 及当前数据库方言（`sqlite` / `mysql`） |

### 2.2 认证与个人凭据

| 方法 | 路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/auth/csrf` | 公开 | 获取当前会话或匿名预登录 CSRF Token |
| `POST` | `/api/v1/auth/login` | 公开 | 校验账号密码并创建服务端持久化会话 |
| `POST` | `/api/v1/auth/logout` | 登录用户 | 销毁当前服务端会话并清理 Cookie |
| `GET` | `/api/v1/auth/me` | 登录用户 | 查询当前登录账号详情（不含密码哈希） |
| `POST` | `/api/v1/auth/password` | 登录用户 | 校验当前密码并轮换个人连接口令 |

### 2.3 用户生命周期管理

| 方法 | 路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/users` | `admin` | 列出所有非删除状态用户 |
| `POST` | `/api/v1/users` | `admin` | 创建新用户并同步认证缓存 |
| `PATCH` | `/api/v1/users/{id}` | `admin` | 更新用户显示名、角色、状态、备注、到期时间或密码 |
| `DELETE` | `/api/v1/users/{id}` | `admin` | 软删除用户、吊销活跃会话并同步禁用 VPN 认证 |
| `POST` | `/api/v1/users/{id}/reset-password` | `admin` | 管理员重置指定用户密码 |
| `POST` | `/api/v1/users/{id}/enable` | `admin` | 启用指定用户 |
| `POST` | `/api/v1/users/{id}/disable` | `admin` | 禁用指定用户并吊销其 Web 会话 |

### 2.4 OpenVPN 服务配置与在线会话

| 方法 | 路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/openvpn/config` | `admin` | 读取结构化 `server.conf` 表单与最近配置版本列表 |
| `POST` | `/api/v1/openvpn/config/preview` | `admin` | 校验候选参数并返回保存前后的逐行 LCS Diff |
| `POST` | `/api/v1/openvpn/config/save` | `admin` | 校验并保存配置草稿（`applied=false`） |
| `POST` | `/api/v1/openvpn/config/apply` | `admin` | 校验、落盘并记录已应用配置版本（`applied=true`） |
| `POST` | `/api/v1/openvpn/config/rollback/{versionId}` | `admin` | 将 `server.conf` 回滚至指定历史版本 |
| `GET` | `/api/v1/openvpn/sessions` | `admin` | 查询当前在线 VPN 客户端会话与守护进程状态 |
| `POST` | `/api/v1/openvpn/sessions/{username}/disconnect` | `admin` | 通过管理套接字断开指定用户连接并记录审计日志 |

### 2.5 客户端配置包导出与审计日志

| 方法 | 路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/profiles` | `admin` | 列出最近生成的客户端导出记录 |
| `POST` | `/api/v1/profiles/generate` | `admin` | 为指定用户生成 `inline_ovpn` 或 `zip` 客户端配置包 |
| `GET` | `/api/v1/profiles/{id}/download` | `admin` | 下载指定客户端配置包并记录下载时间 |
| `GET` | `/api/v1/audit-logs` | `admin` | 查询安全审计日志（支持 `?actionType=` 过滤） |

## 3. 错误响应结构

所有 API 错误均返回标准 HTTP 状态码与机器可读 `reason` 字段：

```json
{
  "ok": false,
  "reason": "CSRF_INVALID"
}
```

常见 `reason` 取值：`AUTH_REQUIRED`（`401`）、`INVALID_PASSWORD` / `USER_DISABLED` / `USER_EXPIRED`（`401`）、`FORBIDDEN` / `CSRF_INVALID`（`403`）、`NOT_FOUND` / `EXPORT_NOT_FOUND`（`404`）、`CONFLICT`（`409`）、`VALIDATION_ERROR` / `INVALID_JSON`（`400`）、`RATE_LIMITED`（`429`）。
