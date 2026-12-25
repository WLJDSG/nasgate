let state = null;
let tenantsCache = [];

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function fmtGiB(bytes) {
  return (Number(bytes || 0) / 1073741824).toFixed(2);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts
  });
  if (res.status === 401) {
    location.href = "/login";
    throw new Error("unauthorized");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function openModal(id) { document.getElementById(id).classList.add("show"); }
function closeModal(id) { document.getElementById(id).classList.remove("show"); }

function fullSub(s) {
  return (state.subdomain_prefix || "") + (s.subdomain || "");
}

async function loadState() {
  state = await api("/api/state");
  renderAll();
  if (state.role === "admin") {
    await loadTenants();
  }
}

async function loadTenants() {
  try {
    const data = await api("/api/admin/tenants");
    tenantsCache = data.tenants || [];
    renderTenants();
  } catch (e) {}
}

function renderAll() {
  document.getElementById("subtitle").textContent = `*.${state.base_domain} · 配置版本 v${state.version}`;
  document.getElementById("userBadge").textContent = `${state.admin_user} (${state.role === "admin" ? "管理员" : "普通用户"})`;
  const usedGiB = fmtGiB(state.used_bytes);
  const qBadge = document.getElementById("quotaBadge");
  if (state.quota_gib > 0) {
    qBadge.className = state.quota_exceeded ? "badge danger" : "badge";
    qBadge.textContent = `本月流量 ${usedGiB} / ${state.quota_gib} GiB`;
  } else {
    qBadge.className = "badge ok";
    qBadge.textContent = `本月已用 ${usedGiB} GiB (不限)`;
  }

  const badge = document.getElementById("nasBadge");
  if (state.client_status.online) {
    badge.className = "badge ok";
    badge.innerHTML = `<span class="dot"></span><span>NAS 在线 (v${state.client_status.version})</span>`;
  } else {
    badge.className = "badge warn";
    badge.innerHTML = `<span class="dot"></span><span>等待 NAS 连接</span>`;
  }

  document.getElementById("tenantsTabBtn").style.display = state.role === "admin" ? "inline-flex" : "none";

  renderPortal();
  renderWebTable();
  renderTCP();
  renderClient();
  renderSecurity();
}

function renderPortal() {
  const root = document.getElementById("tab-portal");
  const enabledWeb = (state.web_services || []).filter(s => s.enabled);
  const groups = {};
  for (const s of enabledWeb) {
    const cat = s.category || "其他服务";
    (groups[cat] ||= []).push(s);
  }
  let html = "";
  const cats = Object.keys(groups);
  if (!cats.length) {
    html += `<div class="card"><p class="card-desc">暂无已启用的 Web 服务，请切换到「Web 服务」标签页添加或开启。</p></div>`;
  }
  for (const cat of cats) {
    html += `<div class="section-title"><span>${esc(cat)}</span></div><div class="grid">`;
    for (const s of groups[cat]) {
      const sub = fullSub(s);
      const url = `https://${sub}.${state.base_domain}${s.path || ""}`;
      const badge = s.require_auth
        ? `<span class="badge ok">统一登录</span>`
        : `<span class="badge warn">App 直通</span>`;
      html += `<a class="card" href="${esc(url)}" target="_blank" rel="noopener">
        <div class="card-head"><h3 class="card-title">${esc(s.name)}</h3>${badge}</div>
        <div class="card-sub">${esc(sub)}.${esc(state.base_domain)}${esc(s.path || "")}</div>
        ${s.description ? `<p class="card-desc">${esc(s.description)}</p>` : ""}
      </a>`;
    }
    html += `</div>`;
  }
  const enabledTCP = (state.tcp_services || []).filter(s => s.enabled);
  if (enabledTCP.length) {
    html += `<div class="section-title"><span>开发数据库（Navicat SSH 隧道）</span></div><div class="grid">`;
    for (const t of enabledTCP) {
      html += `<div class="card">
        <div class="card-head"><h3 class="card-title">${esc(t.name)}</h3><span class="badge ok">SSH 隧道</span></div>
        <div class="card-sub">127.0.0.1:${t.vps_local_port} → ${esc(t.target_host)}:${t.target_port}</div>
        ${t.description ? `<p class="card-desc">${esc(t.description)}</p>` : ""}
      </div>`;
    }
    html += `</div>`;
  }
  root.innerHTML = html;
}

function renderWebTable() {
  const tbody = document.getElementById("webTableBody");
  tbody.innerHTML = (state.web_services || []).map(s => {
    const sub = fullSub(s);
    const target = `${s.target_scheme || "http"}://${s.target_host}:${s.target_port}` + (s.host_header ? ` (Host: ${s.host_header})` : "");
    return `<tr>
      <td><strong>${esc(s.name)}</strong><br><small style="color:var(--muted)">${esc(s.category || "")}</small></td>
      <td><a style="color:#60a5fa" href="https://${esc(sub)}.${esc(state.base_domain)}${esc(s.path || "")}" target="_blank">${esc(sub)}.${esc(state.base_domain)}</a></td>
      <td><code>${esc(target)}</code></td>
      <td><button class="toggle ${s.enabled ? "on" : ""}" onclick="toggleWebEnabled('${esc(s.id)}')">${s.enabled ? "已启用" : "已停用"}</button></td>
      <td><button class="toggle ${s.require_auth ? "auth" : ""}" onclick="toggleWebAuth('${esc(s.id)}')">${s.require_auth ? "统一登录" : "App直通"}</button></td>
      <td style="white-space:nowrap">
        <button class="btn btn-sm" onclick="editWeb('${esc(s.id)}')">编辑</button>
        <button class="btn btn-danger btn-sm" onclick="deleteWeb('${esc(s.id)}')">删除</button>
      </td>
    </tr>`;
  }).join("") || `<tr><td colspan="6" style="color:var(--muted)">尚未添加 Web 服务，点击右上角「+ 添加 Web 服务」。</td></tr>`;
}

async function toggleWebEnabled(id) {
  const svc = state.web_services.find(x => x.id === id);
  if (!svc) return;
  await api(`/api/web-services/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ ...svc, enabled: !svc.enabled })
  });
  toast("已更新并触发热重载");
  await loadState();
}

async function toggleWebAuth(id) {
  const svc = state.web_services.find(x => x.id === id);
  if (!svc) return;
  await api(`/api/web-services/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ ...svc, require_auth: !svc.require_auth })
  });
  toast("已更新认证策略");
  await loadState();
}

function editWeb(id) {
  const s = state.web_services.find(x => x.id === id);
  if (!s) return;
  document.getElementById("webModalTitle").textContent = "编辑 Web 服务";
  document.getElementById("webOrigID").value = s.id;
  document.getElementById("webName").value = s.name || "";
  document.getElementById("webCategory").value = s.category || "";
  document.getElementById("webSubdomain").value = s.subdomain || "";
  document.getElementById("webPath").value = s.path || "";
  document.getElementById("webTargetHost").value = s.target_host || "";
  document.getElementById("webTargetPort").value = s.target_port || "";
  document.getElementById("webTargetScheme").value = s.target_scheme || "http";
  document.getElementById("webHostHeader").value = s.host_header || "";
  document.getElementById("webDesc").value = s.description || "";
  document.getElementById("webEnabled").checked = !!s.enabled;
  document.getElementById("webRequireAuth").checked = !!s.require_auth;
  openModal("webModal");
}

async function deleteWeb(id) {
  if (!confirm(`确定删除 Web 服务 "${id}"？`)) return;
  await api(`/api/web-services/${encodeURIComponent(id)}`, { method: "DELETE" });
  toast("已删除");
  await loadState();
}

function renderTCP() {
  document.getElementById("sshInfoGrid").innerHTML = `
    <div class="kv"><small>SSH 主机</small><strong>${esc(state.frp_public_addr)}</strong></div>
    <div class="kv"><small>SSH 端口</small><strong>${state.ssh_tunnel_port}</strong></div>
    <div class="kv"><small>SSH 用户名（专属）</small><strong>${esc(state.ssh_tunnel_user)}</strong></div>
    <div class="kv"><small>认证方式</small><strong>${state.ssh_has_key ? "Ed25519 私钥" : "未生成"}${state.ssh_has_pass ? " + 密码" : ""}</strong></div>
  `;
  document.getElementById("tcpTableBody").innerHTML = (state.tcp_services || []).map(t => `<tr>
    <td><strong>${esc(t.name)}</strong><br><small style="color:var(--muted)">${esc(t.description || "")}</small></td>
    <td><code>${esc(t.target_host)}:${t.target_port}</code></td>
    <td><code>127.0.0.1:${t.vps_local_port}</code></td>
    <td>${t.allow_direct_ip && t.public_port ? `<code>${esc(state.frp_public_addr)}:${t.public_port}</code>` : `<span style="color:var(--muted)">仅 SSH 隧道</span>`}</td>
    <td><button class="toggle ${t.enabled ? "on" : ""}" onclick="toggleTCPEnabled('${esc(t.id)}')">${t.enabled ? "已启用" : "已停用"}</button></td>
    <td style="white-space:nowrap">
      <button class="btn btn-sm" onclick="editTCP('${esc(t.id)}')">编辑</button>
      <button class="btn btn-danger btn-sm" onclick="deleteTCP('${esc(t.id)}')">删除</button>
    </td>
  </tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">尚未添加 TCP / 数据库服务。</td></tr>`;

  document.getElementById("yourIP").textContent = state.your_ip || "-";
  const allowRows = (state.ip_allowlist || []).map(e => `<tr>
    <td><code>${esc(e.ip)}</code></td>
    <td>${esc(e.note || "")}</td>
    <td>${esc(e.expires_at ? new Date(e.expires_at).toLocaleString() : "长期")}</td>
    <td><button class="btn btn-danger btn-sm" onclick="revokeIP('${esc(e.ip)}')">撤销</button></td>
  </tr>`).join("");
  document.getElementById("allowTableBody").innerHTML = allowRows || `<tr><td colspan="4" style="color:var(--muted)">当前没有已放行的直连 IP</td></tr>`;
}

async function toggleTCPEnabled(id) {
  const t = state.tcp_services.find(x => x.id === id);
  if (!t) return;
  await api(`/api/tcp-services/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ ...t, enabled: !t.enabled })
  });
  toast("已更新 TCP 隧道");
  await loadState();
}

function editTCP(id) {
  const t = state.tcp_services.find(x => x.id === id);
  if (!t) return;
  document.getElementById("tcpModalTitle").textContent = "编辑 TCP 服务";
  document.getElementById("tcpOrigID").value = t.id;
  document.getElementById("tcpName").value = t.name || "";
  document.getElementById("tcpDesc").value = t.description || "";
  document.getElementById("tcpTargetHost").value = t.target_host || "";
  document.getElementById("tcpTargetPort").value = t.target_port || "";
  document.getElementById("tcpVPSPort").value = t.vps_local_port || "";
  document.getElementById("tcpPubPort").value = t.public_port || "";
  document.getElementById("tcpEnabled").checked = !!t.enabled;
  document.getElementById("tcpAllowDirect").checked = !!t.allow_direct_ip;
  openModal("tcpModal");
}

async function deleteTCP(id) {
  if (!confirm(`确定删除 TCP 服务 "${id}"？`)) return;
  await api(`/api/tcp-services/${encodeURIComponent(id)}`, { method: "DELETE" });
  toast("已删除");
  await loadState();
}

async function revokeIP(ip) {
  await api(`/api/allowlist/${encodeURIComponent(ip)}`, { method: "DELETE" });
  toast(`已撤销 ${ip}`);
  await loadState();
}

function renderClient() {
  const cs = state.client_status || {};
  document.getElementById("clientStatusGrid").innerHTML = `
    <div class="kv"><small>在线状态</small><strong>${cs.online ? "在线" : "离线 / 等待首次心跳"}</strong></div>
    <div class="kv"><small>来源 IP</small><strong>${esc(cs.ip || "-")}</strong></div>
    <div class="kv"><small>已同步版本</small><strong>v${cs.version || 0}</strong></div>
    <div class="kv"><small>最后心跳</small><strong>${cs.last_seen ? new Date(cs.last_seen).toLocaleString() : "-"}</strong></div>
  `;
  const compose = `services:
  nasgate-client:
    image: ghcr.io/wljdsg/nasgate:latest
    container_name: nasgate-client
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/data
    environment:
      - MODE=client
      - SERVER_URL=https://${state.admin_subdomain ? state.admin_subdomain + "." : ""}${state.base_domain}
      - TUNNEL_TOKEN=${state.tunnel_token}`;
  document.getElementById("clientComposeBox").textContent = compose;
}

function renderTenants() {
  const tbody = document.getElementById("tenantsTableBody");
  if (!tbody) return;
  tbody.innerHTML = tenantsCache.map(t => {
    const quotaText = t.quota_gib > 0 ? `${fmtGiB(t.used_bytes)} / ${t.quota_gib} GiB` : `${fmtGiB(t.used_bytes)} GiB / 不限`;
    const modeBadge = t.e2ee
      ? `<span class="badge ok">E2EE 盲转发</span>`
      : `<span class="badge">托管模式</span>`;
    return `<tr>
      <td><code>${esc(t.id)}</code> ${t.online ? `<span class="badge ok">在线</span>` : ""} ${modeBadge}</td>
      <td>${esc(t.username)} ${t.role === "admin" ? `<span class="badge ok">管理员</span>` : ""}</td>
      <td><code>${esc(t.subdomain_prefix || "(无前缀)")}</code></td>
      <td>${quotaText} ${t.quota_exceeded ? `<span class="badge danger">已限流</span>` : ""}</td>
      <td>${t.e2ee ? `本地私管 (SSH:${t.e2ee_ssh_public_port})` : `Web ${t.web_count} / TCP ${t.tcp_count}`}</td>
      <td>${t.id === "owner" ? `<span class="badge ok">主账号</span>` : `<button class="toggle ${t.enabled ? "on" : ""}" onclick="toggleTenant('${esc(t.id)}', ${!t.enabled})">${t.enabled ? "已启用" : "已停用"}</button>`}</td>
      <td style="white-space:nowrap">
        ${t.id === "owner" ? "" : `<button class="btn btn-sm" onclick="toggleTenantE2EE('${esc(t.id)}', ${!t.e2ee})">${t.e2ee ? "切托管" : "切E2EE"}</button>`}
        <button class="btn btn-sm" onclick="editTenantQuota('${esc(t.id)}', ${t.quota_gib})">配额</button>
        <button class="btn btn-sm" onclick="resetTenantQuota('${esc(t.id)}')">清零</button>
        <button class="btn btn-sm" onclick="showTenantCompose('${esc(t.id)}')">接入配置</button>
        ${t.id === "owner" ? "" : `<button class="btn btn-danger btn-sm" onclick="deleteTenant('${esc(t.id)}')">删除</button>`}
      </td>
    </tr>`;
  }).join("");
}

async function toggleTenantE2EE(id, e2ee) {
  await api(`/api/admin/tenants/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ e2ee })
  });
  toast(e2ee ? "已切换为 E2EE 端到端加密盲转发模式" : "已切换为托管模式");
  await loadTenants();
}

async function toggleTenant(id, enabled) {
  await api(`/api/admin/tenants/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ enabled })
  });
  toast(enabled ? "已启用用户" : "已停用用户");
  await loadTenants();
}

async function editTenantQuota(id, cur) {
  const val = prompt(`设置用户 ${id} 的月流量配额 (GiB，0 为不限)：`, String(cur));
  if (val === null) return;
  const num = Number(val);
  if (isNaN(num) || num < 0) return alert("请输入大于等于 0 的数字");
  await api(`/api/admin/tenants/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ quota_gib: num })
  });
  toast("配额已更新");
  await loadTenants();
  if (id === state.tenant_id) await loadState();
}

async function resetTenantQuota(id) {
  if (!confirm(`确定将用户 "${id}" 的本月已用流量清零？`)) return;
  await api(`/api/admin/tenants/${encodeURIComponent(id)}/reset-quota`, { method: "POST" });
  toast("本月流量已清零");
  await loadTenants();
  if (id === state.tenant_id) await loadState();
}

function showTenantCompose(id) {
  const t = tenantsCache.find(x => x.id === id);
  if (!t) return;
  const serverURL = `https://${state.admin_subdomain ? state.admin_subdomain + "." : ""}${state.base_domain}`;
  let text = "";
  if (t.e2ee) {
    text = `【E2EE 端到端加密 / 零信任盲转发模式】
你的 HTTPS 证书、登录密码、服务配置与 Navicat SSH 密钥均仅保存在你自己 NAS 本地；
中继服务器只转发加密密文，无法查看任何网页内容、密码或数据库数据。

你的私密管理台：${t.e2ee_admin_url}
Navicat SSH 端口：${t.e2ee_ssh_public_port}（用户名 tunnel，私钥在你自己管理台下载）
子域前缀：${t.subdomain_prefix}
月流量配额：${t.quota_gib > 0 ? t.quota_gib + " GiB" : "不限"}

# 对方 NAS 端 docker-compose.yml
services:
  nasgate-client:
    image: ghcr.io/wljdsg/nasgate:latest
    container_name: nasgate-client
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/data
    environment:
      - MODE=client
      - SERVER_URL=${serverURL}
      - TUNNEL_TOKEN=${t.tunnel_token}
      - LOCAL_ADMIN_USER=${t.username}
      - LOCAL_ADMIN_PASS=请改成你自己的本地强密码`;
  } else {
    text = `管理台地址：${serverURL}
登录用户名：${t.username}
子域前缀：${t.subdomain_prefix || "(无)"}
SSH 用户名：${t.ssh_tunnel_user}
月流量配额：${t.quota_gib > 0 ? t.quota_gib + " GiB" : "不限"}

# NAS 端 docker-compose.yml
services:
  nasgate-client:
    image: ghcr.io/wljdsg/nasgate:latest
    container_name: nasgate-client
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/data
    environment:
      - MODE=client
      - SERVER_URL=${serverURL}
      - TUNNEL_TOKEN=${t.tunnel_token}`;
  }
  document.getElementById("onboardText").textContent = text;
  openModal("onboardModal");
}

async function deleteTenant(id) {
  if (!confirm(`确定删除用户 "${id}" 及其所有服务配置和 SSH 密钥？`)) return;
  await api(`/api/admin/tenants/${encodeURIComponent(id)}`, { method: "DELETE" });
  toast("已删除用户");
  await loadTenants();
}

function renderSecurity() {
  document.getElementById("totpStatusText").textContent = state.totp_enabled
    ? "状态：已开启（登录需输入 6 位动态码）"
    : "状态：未开启（建议开启提升公网安全性）";
  document.getElementById("disableTOTPBtn").style.display = state.totp_enabled ? "inline-flex" : "none";
}

// Event wiring
document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

document.getElementById("logoutBtn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  location.href = "/login";
});

document.getElementById("addWebBtn").addEventListener("click", () => {
  document.getElementById("webModalTitle").textContent = "添加 Web 服务";
  document.getElementById("webForm").reset();
  document.getElementById("webOrigID").value = "";
  document.getElementById("webEnabled").checked = true;
  document.getElementById("webRequireAuth").checked = true;
  openModal("webModal");
});

document.getElementById("webForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const origID = document.getElementById("webOrigID").value;
  const payload = {
    name: document.getElementById("webName").value.trim(),
    category: document.getElementById("webCategory").value.trim(),
    subdomain: document.getElementById("webSubdomain").value.trim().toLowerCase(),
    path: document.getElementById("webPath").value.trim(),
    target_host: document.getElementById("webTargetHost").value.trim(),
    target_port: Number(document.getElementById("webTargetPort").value),
    target_scheme: document.getElementById("webTargetScheme").value,
    host_header: document.getElementById("webHostHeader").value.trim(),
    description: document.getElementById("webDesc").value.trim(),
    enabled: document.getElementById("webEnabled").checked,
    require_auth: document.getElementById("webRequireAuth").checked
  };
  try {
    if (origID) {
      await api(`/api/web-services/${encodeURIComponent(origID)}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      await api("/api/web-services", { method: "POST", body: JSON.stringify(payload) });
    }
    closeModal("webModal");
    toast("已保存，Caddy 与 NAS 将自动同步");
    await loadState();
  } catch (err) { alert(err.message); }
});

document.getElementById("addTCPBtn").addEventListener("click", () => {
  document.getElementById("tcpModalTitle").textContent = "添加 TCP 服务";
  document.getElementById("tcpForm").reset();
  document.getElementById("tcpOrigID").value = "";
  document.getElementById("tcpEnabled").checked = true;
  document.getElementById("tcpAllowDirect").checked = true;
  openModal("tcpModal");
});

document.getElementById("tcpForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const origID = document.getElementById("tcpOrigID").value;
  const payload = {
    name: document.getElementById("tcpName").value.trim(),
    description: document.getElementById("tcpDesc").value.trim(),
    target_host: document.getElementById("tcpTargetHost").value.trim(),
    target_port: Number(document.getElementById("tcpTargetPort").value),
    vps_local_port: Number(document.getElementById("tcpVPSPort").value),
    public_port: Number(document.getElementById("tcpPubPort").value || 0),
    enabled: document.getElementById("tcpEnabled").checked,
    allow_direct_ip: document.getElementById("tcpAllowDirect").checked
  };
  try {
    if (origID) {
      await api(`/api/tcp-services/${encodeURIComponent(origID)}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      await api("/api/tcp-services", { method: "POST", body: JSON.stringify(payload) });
    }
    closeModal("tcpModal");
    toast("已保存 TCP 隧道");
    await loadState();
  } catch (err) { alert(err.message); }
});

document.getElementById("addTenantBtn").addEventListener("click", () => {
  document.getElementById("tenantForm").reset();
  document.getElementById("tenQuota").value = "30";
  document.getElementById("tenE2EE").checked = true;
  openModal("tenantModal");
});

document.getElementById("tenantForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    id: document.getElementById("tenID").value.trim().toLowerCase(),
    username: document.getElementById("tenUser").value.trim(),
    password: document.getElementById("tenPass").value,
    quota_gib: Number(document.getElementById("tenQuota").value || 0),
    subdomain_prefix: document.getElementById("tenPrefix").value.trim().toLowerCase(),
    e2ee: document.getElementById("tenE2EE").checked
  };
  try {
    const res = await api("/api/admin/tenants", { method: "POST", body: JSON.stringify(payload) });
    closeModal("tenantModal");
    await loadTenants();
    let text = "";
    if (res.e2ee) {
      text = `【E2EE 端到端加密 / 零信任盲转发模式】
你的 HTTPS 证书、登录密码、服务配置与 Navicat SSH 密钥均仅保存在你自己 NAS 本地；
中继服务器只转发加密密文，无法查看任何网页内容、密码或数据库数据。

你的私密管理台：${res.e2ee_admin_url}
Navicat SSH 端口：${res.e2ee_ssh_public_port}（用户名 tunnel，私钥在你自己管理台下载）
子域前缀：${res.prefix}
月流量配额：${res.quota_gib > 0 ? res.quota_gib + " GiB" : "不限"}

# 对方 NAS 端 docker-compose.yml
services:
  nasgate-client:
    image: ghcr.io/wljdsg/nasgate:latest
    container_name: nasgate-client
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/data
    environment:
      - MODE=client
      - SERVER_URL=${res.server_url}
      - TUNNEL_TOKEN=${res.tunnel_token}
      - LOCAL_ADMIN_USER=${res.username}
      - LOCAL_ADMIN_PASS=请改成你自己的本地强密码`;
    } else {
      text = `管理台地址：${res.server_url}
登录用户名：${res.username}
初始密码：${payload.password}
子域前缀：${res.prefix}
月流量配额：${res.quota_gib > 0 ? res.quota_gib + " GiB" : "不限"}

# NAS 端 docker-compose.yml
services:
  nasgate-client:
    image: ghcr.io/wljdsg/nasgate:latest
    container_name: nasgate-client
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./data:/data
    environment:
      - MODE=client
      - SERVER_URL=${res.server_url}
      - TUNNEL_TOKEN=${res.tunnel_token}`;
    }
    document.getElementById("onboardText").textContent = text;
    openModal("onboardModal");
  } catch (err) { alert(err.message); }
});

document.getElementById("copyOnboardBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText(document.getElementById("onboardText").textContent);
  toast("已复制接入信息");
});

document.getElementById("allowMeBtn").addEventListener("click", async () => {
  const data = await api("/api/allowlist/me", { method: "POST", body: JSON.stringify({ hours: 12 }) });
  toast(`已放行 ${data.ip}（12 小时有效）`);
  await loadState();
});

document.getElementById("regenSSHKeyBtn").addEventListener("click", async () => {
  if (!confirm("重置私钥后，旧的 Navicat 私钥将立即失效，确定？")) return;
  await api("/api/ssh/regen-key", { method: "POST" });
  toast("已生成新私钥，请重新下载");
  await loadState();
});

document.getElementById("copyComposeBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText(document.getElementById("clientComposeBox").textContent);
  toast("已复制 docker-compose.yml");
});

document.getElementById("saveAdminPassBtn").addEventListener("click", async () => {
  const p = document.getElementById("newAdminPass").value;
  try {
    await api("/api/security/password", { method: "POST", body: JSON.stringify({ new_password: p }) });
    document.getElementById("newAdminPass").value = "";
    toast("密码已更新");
  } catch (err) { alert(err.message); }
});

document.getElementById("saveSSHPassBtn").addEventListener("click", async () => {
  const p = document.getElementById("newSSHPass").value;
  try {
    await api("/api/ssh/password", { method: "POST", body: JSON.stringify({ password: p }) });
    document.getElementById("newSSHPass").value = "";
    toast(p ? "SSH 隧道密码已更新" : "SSH 隧道密码已清除");
    await loadState();
  } catch (err) { alert(err.message); }
});

document.getElementById("setupTOTPBtn").addEventListener("click", async () => {
  const data = await api("/api/security/totp/setup", { method: "POST" });
  document.getElementById("totpSecretOut").value = data.secret;
  document.getElementById("totpSetupBox").style.display = "block";
});

document.getElementById("enableTOTPBtn").addEventListener("click", async () => {
  const code = document.getElementById("totpConfirmCode").value.trim();
  try {
    await api("/api/security/totp/enable", { method: "POST", body: JSON.stringify({ code }) });
    document.getElementById("totpSetupBox").style.display = "none";
    toast("2FA 已开启");
    await loadState();
  } catch (err) { alert(err.message); }
});

document.getElementById("disableTOTPBtn").addEventListener("click", async () => {
  if (!confirm("确定关闭两步验证？")) return;
  await api("/api/security/totp/disable", { method: "POST" });
  toast("2FA 已关闭");
  await loadState();
});

document.getElementById("revokeSessionsBtn").addEventListener("click", async () => {
  if (!confirm("确定注销全部设备会话？")) return;
  await api("/api/security/revoke-sessions", { method: "POST" });
  location.href = "/login";
});

loadState();
