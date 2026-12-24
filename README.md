# NasGate · 单镜像双模式家庭 NAS 公网网关

**一个 Docker 镜像（`amd64` + `arm64`），同时搞定公网 VPS 服务端与家里 NAS 客户端：**
- **内置 Caddy**：自动申请/续签 HTTPS 证书，支持逐服务热重载，支持 `/data/extra.caddy` 保留其他站点规则。
- **内置统一登录网关 & 个人导航页**：一次登录，同主域所有受保护服务免登；支持可选 TOTP 2FA、防爆破限流、一键注销所有设备会话。
- **内置 `frps` / `frpc` 隧道**：`frps` 严格锁死 `proxyBindAddr = 127.0.0.1`，绝不将数据库端口裸露到公网。
- **内置零 Shell 受限 SSH 隧道网关（`2222`）**：专为 **Navicat / DataGrip / Redis 客户端** 设计，拒绝一切 Shell/Exec/SSRF，仅允许转发已启用的内部数据库端口。
- **可选临时 IP 白名单直连**：网页一键「放行我当前 IP（12 小时）」，给不支持 SSH 隧道的本地代码或工具使用，过期自动关闭。

---

## 快速使用（两步启动）

直接拉取多架构公共镜像 `ghcr.io/wljdsg/nasgate:latest`（同时支持 `linux/amd64` 与 `linux/arm64`），无需本地编译：

### 1. 公网 VPS（`MODE=server`）
放行端口：`80/tcp`、`443/tcp`（Caddy）、`7000/tcp`（frps）、`2222/tcp`（SSH 隧道）、`20000-20999/tcp`（可选临时 IP 直连）。

复制 `deploy/server/` 到 VPS，填写 `.env` 后运行：
```bash
docker compose up -d
```
打开 `https://<ADMIN_SUBDOMAIN>.<BASE_DOMAIN>` 即可进入管理台配置所有服务。

### 2. 家里 NAS（`MODE=client`）
复制 `deploy/client/` 到 NAS，填写相同的 `SERVER_URL` 和 `TUNNEL_TOKEN` 后运行：
```bash
docker compose up -d
```
启动后会自动从服务端同步所有已启用的 Web 与 TCP 服务，无需手动写 `frpc.toml`。

---

## Navicat 连接 MySQL / Redis 教程

1. 打开 NasGate 管理台 → **数据库 / TCP (Navicat)**，点击 **下载私钥 (.pem)**。
2. 在 Navicat 新建连接：
   - **常规页**：主机填 `127.0.0.1`，端口填表格里的 **「VPS 内部映射端口」**（如 MySQL `13306`、Redis `16380`），用户名/密码填你数据库自己的账号密码。
   - **SSH 页**：勾选「使用 SSH 隧道」，主机填 VPS 公网 IP/域名，端口填 `2222`，用户名填 `tunnel`，验证方法选「公钥」并导入刚才下载的 `.pem` 私钥。
3. 保存后双击即可在任何外网环境下安全直连家里数据库。

---

## 构建与发布镜像

本地构建：
```bash
docker build -t nasgate:latest .
```
项目已附带 `.github/workflows/docker-publish.yml`，推送到自己的 GitHub 仓库后打 tag（如 `v1.0.0`）即可自动构建并发布 `linux/amd64` + `linux/arm64` 多架构镜像到 `ghcr.io`。
