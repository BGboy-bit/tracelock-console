const SEED_RULES = [{"id": "identity_card_cn", "name": "Chinese ID Card", "pattern": "\\b\\d{17}[\\dXx]\\b", "severity": "High", "category": "Personal Data", "description": "Detects likely Chinese national identity numbers.", "enabled": true}, {"id": "mobile_cn", "name": "China Mobile Number", "pattern": "\\b1[3-9]\\d{9}\\b", "severity": "Medium", "category": "Personal Data", "description": "Detects likely Chinese mainland mobile phone numbers.", "enabled": true}, {"id": "bank_card_like", "name": "Bank Card Sequence", "pattern": "\\b(?:\\d[ -]?){16,19}\\b", "severity": "High", "category": "Financial Data", "description": "Detects bank-card-like long numeric sequences.", "enabled": true}, {"id": "credential_keywords", "name": "Credential Pattern", "pattern": "(?i)(password|passwd|secret|token|access[_-]?key)\\s*[:=]\\s*['\\\"]?[^\\s'\\\";,]+", "severity": "High", "category": "Credential", "description": "Detects common credential assignment patterns.", "enabled": true}];
const SEED_LOGS = [{"id": "log_demo_001", "time": "2026-03-19T09:18:05", "filePath": "D:\\demo\\employee_info.txt", "fileName": "employee_info.txt", "ruleId": "identity_card_cn", "ruleName": "Chinese ID Card", "severity": "High", "category": "Personal Data", "matchedText": "110105199001011234", "excerpt": "Name: Zhang San, ID: 110105199001011234, mobile: 13800138000", "action": "Recorded and queued", "clientId": "client_demo_01", "hostName": "WIN-DEMO-01", "reported": true}, {"id": "log_demo_002", "time": "2026-03-19T09:40:31", "filePath": "D:\\demo\\keys.txt", "fileName": "keys.txt", "ruleId": "credential_keywords", "ruleName": "Credential Pattern", "severity": "High", "category": "Credential", "matchedText": "token=abc123-secret-demo", "excerpt": "api token=abc123-secret-demo should not be shared", "action": "Recorded and queued", "clientId": "client_demo_01", "hostName": "WIN-DEMO-01", "reported": false}, {"id": "log_demo_003", "time": "2026-03-19T10:03:44", "filePath": "D:\\demo\\contacts.csv", "fileName": "contacts.csv", "ruleId": "mobile_cn", "ruleName": "China Mobile Number", "severity": "Medium", "category": "Personal Data", "matchedText": "13911223344", "excerpt": "Li Si, 13911223344, marketing department", "action": "Recorded locally", "clientId": "client_demo_02", "hostName": "WIN-DEMO-02", "reported": false}];
const SEED_CLIENTS = [{"clientId": "client_demo_01", "hostName": "WIN-DEMO-01", "running": true, "ruleCount": 4, "eventCount": 2, "lastSeen": "2026-03-19T10:10:00", "monitorDirs": ["D:\\demo", "D:\\projects\\source"]}, {"clientId": "client_demo_02", "hostName": "WIN-DEMO-02", "running": true, "ruleCount": 4, "eventCount": 1, "lastSeen": "2026-03-19T10:09:16", "monitorDirs": ["D:\\audit"]}];

const STORAGE_KEYS = {
  rules: "dlp_rules",
  logs: "dlp_logs",
  clients: "dlp_clients",
  settings: "dlp_admin_settings"
};

const state = {
  rules: [],
  logs: [],
  clients: [],
  selectedRuleId: "",
  selectedLogId: "",
  settings: loadSettings(),
  fallbackNotified: false
};

function loadSettings() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.settings);
    if (raw) {
      return {
        apiBaseUrl: "http://127.0.0.1:5000",
        useMockOnly: false,
        ...JSON.parse(raw)
      };
    }
  } catch (error) {
    console.error(error);
  }
  return {
    apiBaseUrl: "http://127.0.0.1:5000",
    useMockOnly: false
  };
}

function saveSettingsState() {
  localStorage.setItem(STORAGE_KEYS.settings, JSON.stringify(state.settings));
}

function ensureSeeds() {
  if (!localStorage.getItem(STORAGE_KEYS.rules)) {
    localStorage.setItem(STORAGE_KEYS.rules, JSON.stringify(SEED_RULES));
  }
  if (!localStorage.getItem(STORAGE_KEYS.logs)) {
    localStorage.setItem(STORAGE_KEYS.logs, JSON.stringify(SEED_LOGS));
  }
  if (!localStorage.getItem(STORAGE_KEYS.clients)) {
    localStorage.setItem(STORAGE_KEYS.clients, JSON.stringify(SEED_CLIENTS));
  }
}

function readJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch (error) {
    console.error(error);
    return fallback;
  }
}

function writeJson(key, value) {
  localStorage.setItem(key, JSON.stringify(value));
}

function uid(prefix = "id") {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`;
}

function nowIso() {
  return new Date().toISOString().slice(0, 19);
}

function formatTime(value) {
  return value ? String(value).replace("T", " ") : "";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityClass(severity) {
  const key = String(severity || "").toLowerCase();
  if (key === "high") return "high";
  if (key === "medium") return "medium";
  return "low";
}

function showToast(message, type = "info") {
  const container = document.getElementById("toastContainer");
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 2800);
}

function setConnectionBadge(mode) {
  const badge = document.getElementById("connectionBadge");
  badge.classList.remove("neutral", "remote", "mock");
  if (mode === "REMOTE") {
    badge.classList.add("remote");
    badge.textContent = "REMOTE";
  } else if (mode === "MOCK") {
    badge.classList.add("mock");
    badge.textContent = "MOCK";
  } else {
    badge.classList.add("neutral");
    badge.textContent = "AUTO";
  }
}

class LocalApi {
  async getRules() {
    return readJson(STORAGE_KEYS.rules, []);
  }

  async saveRule(rule) {
    const rules = readJson(STORAGE_KEYS.rules, []);
    const index = rules.findIndex((item) => item.id === rule.id);
    if (index >= 0) {
      rules[index] = { ...rules[index], ...rule };
    } else {
      rules.unshift(rule);
    }
    writeJson(STORAGE_KEYS.rules, rules);
    return rule;
  }

  async deleteRule(ruleId) {
    const rules = readJson(STORAGE_KEYS.rules, []);
    writeJson(STORAGE_KEYS.rules, rules.filter((item) => item.id !== ruleId));
    return true;
  }

  async getLogs() {
    return readJson(STORAGE_KEYS.logs, []);
  }

  async addLog(log) {
    const logs = readJson(STORAGE_KEYS.logs, []);
    logs.unshift(log);
    writeJson(STORAGE_KEYS.logs, logs.slice(0, 5000));
    return log;
  }

  async getClients() {
    return readJson(STORAGE_KEYS.clients, []);
  }

  async heartbeat(payload) {
    const clients = readJson(STORAGE_KEYS.clients, []);
    const index = clients.findIndex((item) => item.clientId === payload.clientId);
    const nextItem = { ...payload, lastSeen: payload.lastSeen || nowIso() };
    if (index >= 0) {
      clients[index] = { ...clients[index], ...nextItem };
    } else {
      clients.unshift(nextItem);
    }
    writeJson(STORAGE_KEYS.clients, clients.slice(0, 200));
    return nextItem;
  }

  async health() {
    return { success: true, mode: "mock" };
  }
}

class RemoteApi {
  constructor(baseUrl) {
    this.baseUrl = String(baseUrl || "").replace(/\/$/, "");
  }

  async request(path, options = {}) {
    const response = await fetch(this.baseUrl + path, {
      headers: { "Content-Type": "application/json" },
      ...options
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return response.json();
  }

  async getRules() {
    const payload = await this.request("/api/rules");
    return payload.data ?? payload.rules ?? [];
  }

  async saveRule(rule) {
    const payload = await this.request("/api/rules", {
      method: "POST",
      body: JSON.stringify(rule)
    });
    return payload.data ?? rule;
  }

  async deleteRule(ruleId) {
    const payload = await this.request(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: "DELETE"
    });
    return payload.success ?? true;
  }

  async getLogs() {
    const payload = await this.request("/api/logs");
    return payload.data ?? [];
  }

  async addLog(log) {
    const payload = await this.request("/api/logs", {
      method: "POST",
      body: JSON.stringify(log)
    });
    return payload.data ?? log;
  }

  async getClients() {
    const payload = await this.request("/api/clients");
    return payload.data ?? [];
  }

  async heartbeat(data) {
    const payload = await this.request("/api/clients/heartbeat", {
      method: "POST",
      body: JSON.stringify(data)
    });
    return payload.data ?? data;
  }

  async health() {
    return this.request("/api/health");
  }
}

const localApi = new LocalApi();

function remoteApi() {
  return new RemoteApi(state.settings.apiBaseUrl);
}

async function withFallback(remoteAction, localAction) {
  if (state.settings.useMockOnly) {
    setConnectionBadge("MOCK");
    return localAction();
  }

  try {
    const result = await remoteAction();
    setConnectionBadge("REMOTE");
    return result;
  } catch (error) {
    setConnectionBadge("MOCK");
    if (!state.fallbackNotified) {
      showToast("远程接口不可达，已自动切换到本地 mock 数据。", "warning");
      state.fallbackNotified = true;
    }
    return localAction();
  }
}

const api = {
  getRules: () => withFallback(() => remoteApi().getRules(), () => localApi.getRules()),
  saveRule: (rule) => withFallback(() => remoteApi().saveRule(rule), () => localApi.saveRule(rule)),
  deleteRule: (ruleId) => withFallback(() => remoteApi().deleteRule(ruleId), () => localApi.deleteRule(ruleId)),
  getLogs: () => withFallback(() => remoteApi().getLogs(), () => localApi.getLogs()),
  addLog: (log) => withFallback(() => remoteApi().addLog(log), () => localApi.addLog(log)),
  getClients: () => withFallback(() => remoteApi().getClients(), () => localApi.getClients()),
  heartbeat: (data) => withFallback(() => remoteApi().heartbeat(data), () => localApi.heartbeat(data)),
};

function deriveRuleId(name) {
  const seed = String(name || "").trim().toLowerCase();
  const normalized = seed
    .replace(/\s+/g, "_")
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return normalized || uid("rule");
}

function getFilteredRules() {
  const keyword = document.getElementById("ruleSearchInput").value.trim().toLowerCase();
  if (!keyword) return [...state.rules];
  return state.rules.filter((rule) =>
    [rule.name, rule.category, rule.pattern, rule.description]
      .join(" ")
      .toLowerCase()
      .includes(keyword)
  );
}

function getFilteredLogs() {
  const keyword = document.getElementById("logSearchInput").value.trim().toLowerCase();
  const severity = document.getElementById("logSeverityFilter").value;
  return state.logs.filter((log) => {
    const severityMatch = severity === "ALL" || String(log.severity).toLowerCase() === severity.toLowerCase();
    const keywordMatch = !keyword || [log.fileName, log.ruleName, log.matchedText, log.filePath].join(" ").toLowerCase().includes(keyword);
    return severityMatch && keywordMatch;
  });
}

function renderDashboard() {
  document.getElementById("dashboardRuleCount").textContent = state.rules.length;
  document.getElementById("dashboardLogCount").textContent = state.logs.length;
  document.getElementById("dashboardClientCount").textContent = state.clients.length;
  document.getElementById("dashboardHighCount").textContent = state.logs.filter((log) => String(log.severity).toLowerCase() === "high").length;

  const tbody = document.getElementById("dashboardLogTableBody");
  const items = state.logs.slice(0, 8);
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="6">暂无日志数据</td></tr>`;
    return;
  }

  tbody.innerHTML = items.map((log) => `
    <tr>
      <td>${escapeHtml(formatTime(log.time))}</td>
      <td>${escapeHtml(log.fileName)}</td>
      <td>${escapeHtml(log.ruleName)}</td>
      <td><span class="severity ${severityClass(log.severity)}">${escapeHtml(log.severity)}</span></td>
      <td>${escapeHtml(log.matchedText)}</td>
      <td>${log.reported ? "Yes" : "No"}</td>
    </tr>
  `).join("");
}

function fillRuleForm(rule) {
  document.getElementById("ruleId").value = rule?.id || "";
  document.getElementById("ruleName").value = rule?.name || "";
  document.getElementById("ruleCategory").value = rule?.category || "";
  document.getElementById("ruleSeverity").value = rule?.severity || "Medium";
  document.getElementById("rulePattern").value = rule?.pattern || "";
  document.getElementById("ruleEnabled").checked = rule?.enabled ?? true;
  document.getElementById("ruleDescription").value = rule?.description || "";
}

function clearRuleForm() {
  state.selectedRuleId = "";
  fillRuleForm(null);
}

function readRuleForm() {
  const name = document.getElementById("ruleName").value.trim();
  return {
    id: document.getElementById("ruleId").value.trim() || deriveRuleId(name),
    name,
    category: document.getElementById("ruleCategory").value.trim(),
    severity: document.getElementById("ruleSeverity").value,
    pattern: document.getElementById("rulePattern").value.trim(),
    enabled: document.getElementById("ruleEnabled").checked,
    description: document.getElementById("ruleDescription").value.trim()
  };
}

function renderRules() {
  const tbody = document.getElementById("ruleTableBody");
  const rules = getFilteredRules();

  if (!rules.length) {
    tbody.innerHTML = `<tr><td colspan="6">暂无符合条件的规则</td></tr>`;
    return;
  }

  tbody.innerHTML = rules.map((rule) => `
    <tr data-id="${escapeHtml(rule.id)}" class="${rule.id === state.selectedRuleId ? "is-selected" : ""}">
      <td>${escapeHtml(rule.name)}</td>
      <td>${escapeHtml(rule.pattern)}</td>
      <td><span class="severity ${severityClass(rule.severity)}">${escapeHtml(rule.severity)}</span></td>
      <td>${escapeHtml(rule.category || "-")}</td>
      <td>${rule.enabled ? "是" : "否"}</td>
      <td>${escapeHtml(rule.description || "-")}</td>
    </tr>
  `).join("");
}

function renderLogDetail() {
  const target = document.getElementById("logDetail");
  const log = state.logs.find((item) => item.id === state.selectedLogId);
  if (!log) {
    target.classList.add("empty");
    target.innerHTML = "请选择一条日志查看详情";
    return;
  }

  target.classList.remove("empty");
  target.innerHTML = `
    <p><strong>时间：</strong>${escapeHtml(formatTime(log.time))}</p>
    <p><strong>文件名：</strong>${escapeHtml(log.fileName)}</p>
    <p><strong>文件路径：</strong>${escapeHtml(log.filePath)}</p>
    <p><strong>命中规则：</strong>${escapeHtml(log.ruleName)}</p>
    <p><strong>严重级别：</strong><span class="severity ${severityClass(log.severity)}">${escapeHtml(log.severity)}</span></p>
    <p><strong>分类：</strong>${escapeHtml(log.category)}</p>
    <p><strong>命中内容：</strong>${escapeHtml(log.matchedText)}</p>
    <p><strong>上下文摘录：</strong>${escapeHtml(log.excerpt || "-")}</p>
    <p><strong>动作：</strong>${escapeHtml(log.action || "-")}</p>
    <p><strong>客户端：</strong>${escapeHtml(log.clientId || "-")} / ${escapeHtml(log.hostName || "-")}</p>
    <p><strong>已上报：</strong>${log.reported ? "Yes" : "No"}</p>
  `;
}

function renderLogs() {
  const tbody = document.getElementById("logTableBody");
  const logs = getFilteredLogs();

  if (!logs.length) {
    tbody.innerHTML = `<tr><td colspan="8">暂无符合条件的日志</td></tr>`;
    state.selectedLogId = "";
    renderLogDetail();
    return;
  }

  if (!logs.some((item) => item.id === state.selectedLogId)) {
    state.selectedLogId = logs[0].id;
  }

  tbody.innerHTML = logs.map((log) => `
    <tr data-id="${escapeHtml(log.id)}" class="${log.id === state.selectedLogId ? "is-selected" : ""}">
      <td>${escapeHtml(formatTime(log.time))}</td>
      <td>${escapeHtml(log.fileName)}</td>
      <td>${escapeHtml(log.ruleName)}</td>
      <td><span class="severity ${severityClass(log.severity)}">${escapeHtml(log.severity)}</span></td>
      <td>${escapeHtml(log.category || "-")}</td>
      <td>${escapeHtml(log.matchedText || "-")}</td>
      <td>${escapeHtml(log.action || "-")}</td>
      <td>${log.reported ? "Yes" : "No"}</td>
    </tr>
  `).join("");

  renderLogDetail();
}

function renderClients() {
  const container = document.getElementById("clientList");
  if (!state.clients.length) {
    container.innerHTML = `<div class="detail-panel empty">暂无客户端心跳数据</div>`;
    return;
  }

  container.innerHTML = state.clients.map((client) => {
    const dirs = Array.isArray(client.monitorDirs) ? client.monitorDirs : [];
    return `
      <article class="client-card">
        <h3>${escapeHtml(client.hostName || client.clientId)}</h3>
        <div class="client-meta">
          Client ID: ${escapeHtml(client.clientId || "-")} · 最近在线：${escapeHtml(formatTime(client.lastSeen))}
        </div>
        <div>
          <span class="state-pill ${client.running ? "ok" : ""}">${client.running ? "运行中" : "已停止"}</span>
        </div>
        <ul>
          <li>规则数量：${escapeHtml(client.ruleCount ?? 0)}</li>
          <li>事件数量：${escapeHtml(client.eventCount ?? 0)}</li>
          <li>监控目录：${escapeHtml(dirs.join(" | ") || "-")}</li>
        </ul>
      </article>
    `;
  }).join("");
}

function renderSettings() {
  document.getElementById("apiBaseInput").value = state.settings.apiBaseUrl || "";
  document.getElementById("useMockToggle").checked = !!state.settings.useMockOnly;
}

async function refreshAll(showTips = false) {
  state.fallbackNotified = false;
  const [rules, logs, clients] = await Promise.all([
    api.getRules(),
    api.getLogs(),
    api.getClients()
  ]);

  state.rules = Array.isArray(rules) ? rules : [];
  state.logs = Array.isArray(logs) ? logs : [];
  state.clients = Array.isArray(clients) ? clients : [];

  renderDashboard();
  renderRules();
  renderLogs();
  renderClients();
  renderSettings();

  if (showTips) {
    showToast("数据已刷新", "success");
  }
}

function exportLogsCsv() {
  const rows = getFilteredLogs();
  const header = ["Time", "FileName", "FilePath", "RuleName", "Severity", "Category", "MatchedText", "Action", "Reported"];
  const body = rows.map((item) => [
    item.time,
    item.fileName,
    item.filePath,
    item.ruleName,
    item.severity,
    item.category,
    item.matchedText,
    item.action,
    item.reported ? "Yes" : "No"
  ]);

  const escapeCell = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  const csv = [header, ...body].map((line) => line.map(escapeCell).join(",")).join("\n");

  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `dlp_logs_${Date.now()}.csv`;
  link.click();
  URL.revokeObjectURL(link.href);
}

async function saveRuleFromForm() {
  const rule = readRuleForm();
  if (!rule.name || !rule.pattern) {
    showToast("规则名称和正则模式不能为空。", "warning");
    return;
  }

  await api.saveRule(rule);
  state.selectedRuleId = rule.id;
  await refreshAll();
  fillRuleForm(state.rules.find((item) => item.id === state.selectedRuleId) || rule);
  showToast("规则已保存", "success");
}

async function deleteSelectedRule() {
  const ruleId = state.selectedRuleId || document.getElementById("ruleId").value.trim();
  if (!ruleId) {
    showToast("请先选择一条规则。", "warning");
    return;
  }

  await api.deleteRule(ruleId);
  state.selectedRuleId = "";
  clearRuleForm();
  await refreshAll();
  showToast("规则已删除", "success");
}

async function testConnection() {
  if (state.settings.useMockOnly) {
    setConnectionBadge("MOCK");
    showToast("当前已开启仅 mock 模式。", "info");
    return;
  }

  try {
    const payload = await remoteApi().health();
    setConnectionBadge("REMOTE");
    showToast(payload.message || "远程接口连接成功。", "success");
  } catch (error) {
    setConnectionBadge("MOCK");
    showToast("远程接口不可达，将继续使用本地 mock 数据。", "warning");
  }
}

async function simulateHeartbeat() {
  const payload = {
    clientId: uid("client_demo"),
    hostName: `WIN-SIM-${Math.random().toString(36).slice(2, 5).toUpperCase()}`,
    running: true,
    ruleCount: state.rules.length,
    eventCount: state.logs.length,
    lastSeen: nowIso(),
    monitorDirs: [String.raw`D:\demo\simulated`, String.raw`D:\demo\archive`]
  };
  await api.heartbeat(payload);
  await refreshAll();
  showToast("已模拟一台终端发送心跳。", "success");
}

function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((item) => item.classList.remove("active"));
      button.classList.add("active");

      const view = button.dataset.view;
      document.querySelectorAll(".view").forEach((panel) => panel.classList.remove("active"));
      document.getElementById(`view-${view}`).classList.add("active");
    });
  });

  document.getElementById("refreshAllBtn").addEventListener("click", () => refreshAll(true));
  document.getElementById("reloadRuleBtn").addEventListener("click", () => refreshAll(true));
  document.getElementById("refreshClientBtn").addEventListener("click", () => refreshAll(true));

  document.getElementById("ruleSearchInput").addEventListener("input", renderRules);
  document.getElementById("logSearchInput").addEventListener("input", renderLogs);
  document.getElementById("logSeverityFilter").addEventListener("change", renderLogs);

  document.getElementById("saveRuleBtn").addEventListener("click", saveRuleFromForm);
  document.getElementById("resetRuleBtn").addEventListener("click", () => {
    clearRuleForm();
    renderRules();
  });
  document.getElementById("deleteRuleBtn").addEventListener("click", deleteSelectedRule);

  document.getElementById("exportLogsBtn").addEventListener("click", exportLogsCsv);

  document.getElementById("saveSettingsBtn").addEventListener("click", () => {
    state.settings.apiBaseUrl = document.getElementById("apiBaseInput").value.trim() || "http://127.0.0.1:5000";
    state.settings.useMockOnly = document.getElementById("useMockToggle").checked;
    saveSettingsState();
    setConnectionBadge(state.settings.useMockOnly ? "MOCK" : "AUTO");
    showToast("设置已保存", "success");
  });

  document.getElementById("testConnectionBtn").addEventListener("click", testConnection);
  document.getElementById("seedHeartbeatBtn").addEventListener("click", simulateHeartbeat);

  document.getElementById("ruleTableBody").addEventListener("click", (event) => {
    const row = event.target.closest("tr[data-id]");
    if (!row) return;
    state.selectedRuleId = row.dataset.id;
    fillRuleForm(state.rules.find((item) => item.id === state.selectedRuleId));
    renderRules();
  });

  document.getElementById("logTableBody").addEventListener("click", (event) => {
    const row = event.target.closest("tr[data-id]");
    if (!row) return;
    state.selectedLogId = row.dataset.id;
    renderLogs();
  });
}

async function init() {
  ensureSeeds();
  bindEvents();
  renderSettings();
  setConnectionBadge(state.settings.useMockOnly ? "MOCK" : "AUTO");
  fillRuleForm(null);
  await refreshAll();
}

window.addEventListener("DOMContentLoaded", init);
