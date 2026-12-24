# NasGate · 单镜像双模式多租户家庭 NAS 公网网关

**一个 Docker 镜像（`linux/amd64` + `linux/arm64`），既可以一人自用，也可以一台 VPS 安全共享给多位亲友使用：**
- **内置 Caddy**：自动申请/续签 HTTPS 证书，支持逐服务热重载，支持 `/data/extra.caddy` 保留其他站点规则。
- **多租户完全隔离（`v1.1.0`）**：管理员可在后台一键创建新用户，每个用户拥有：
  - 独立登录账密与可选 2FA（Cookie 按用户严格隔离，互不可见）
  - 独立子域名前缀（如 `alice-nas.你的域名`）
  - 独立 `TUNNEL_TOKEN`（`frps` HTTP 插件强制校验归属，杜绝抢占域名/端口）
  - 独立 Navicat SSH 隧道用户名与 Ed25519 私钥（仅允许转发本人名下数据库端口）
  - 独立月流量配额（GiB，刷完自动仅暂停该用户至次月 1 号，绝不拖累主管理员）
- **内置 `frps` / `frpc` 隧道**：`frps` 严格锁死 `proxyBindAddr = 127.0.0.1`，绝不将数据库端口裸露到公网。
- **内置零 Shell 受限 SSH 隧道网关（`2222`）**：专为 **Navicat / DataGrip / Redis 客户端** 设计，拒绝一切 Shell/Exec/SSRF。
- **可选临时 IP 白名单直连**：网页一键「放行我当前 IP（12 小时）」，仅对本人名下 TCP 端口生效，过期自动关闭。

---

## 快速使用

直接拉取多架构公共镜像 `ghcr.io/wljdsg/nasgate:latest`（免登录匿名拉取，同时支持 `amd64` 与 `arm64`）：

### 1. 公网 VPS（`MODE=server`）
放行端口：`80/tcp`、`443/tcp`（Caddy）、`7000/tcp`（frps）、`2222/tcp`（SSH 隧道）、`20000-20999/tcp`（可选临时 IP 直连）。

复制 `deploy/server/` 到 VPS，填写 `.env` 后运行：
```bash
docker compose up -d
```
打开 `https://<ADMIN_SUBDOMAIN>.<BASE_DOMAIN>` 即可进入管理台配置所有服务。从 `v1.0.x` 升级时会自动将原有配置无缝迁移至主管理员 `owner` 租户。

### 2. 家里 NAS（`MODE=client`）
复制 `deploy/client/` 到 NAS，填写相同的 `SERVER_URL` 和自己的 `TUNNEL_TOKEN` 后运行：
```bash
docker compose up -d
```

### 3. 共享给朋友使用（无需对方买 VPS）
1. 管理员登录管理台 → **租户管理 (多用户)** → **+ 新建用户**，填写用户名、初始密码、月流量配额（默认 30 GiB）。
2. 将弹窗生成的接入信息（`SERVER_URL` + 对方专属 `TUNNEL_TOKEN` + `docker-compose.yml`）发给对方。
3. 对方在自己 NAS 拉取 `ghcr.io/wljdsg/nasgate:latest` 启动即可，只同步和管理自己的服务与数据库。

---

## Navicat 连接 MySQL / Redis 教程

1. 打开 NasGate 管理台 → **数据库 / TCP (Navicat)**，点击 **下载私钥 (.pem)**。
2. 在 Navicat 新建连接：
   - **常规页**：主机填 `127.0.0.1`，端口填表格里的 **「VPS 内部映射端口」**（如 MySQL `13306`、Redis `16380`），用户名/密码填你数据库自己的账号密码。
   - **SSH 页**：勾选「使用 SSH 隧道」，主机填 VPS 公网 IP/域名，端口填 `2222`，用户名填管理台显示的专属「SSH 用户名」，验证方法选「公钥」并导入刚才下载的 `.pem` 私钥。
3. 保存后双击即可在任何外网环境下安全直连家里数据库。
