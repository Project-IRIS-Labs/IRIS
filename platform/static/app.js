"use strict";

const state = {
  csrf: "",
  username: "admin",
  overview: null,
  incidents: [],
  datasets: [],
  selected: null,
  view: "overview",
  refreshTimer: null,
  logTimer: null,
  trendTimer: null,
  logMeta: null,
  logsLoaded: false,
  logLoading: false,
  trendLoading: false,
  pendingLogTarget: null,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatDate(value, withSeconds = false) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("ko-KR", {
    month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
    second: withSeconds ? "2-digit" : undefined, hour12: false,
  }).format(date);
}

function formatUtc(value, withSeconds = true) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined,
    hour12: false,
  }).format(date).replace(",", "");
}

function isoToUtcInput(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().slice(0, 19);
}

function utcInputToIso(value) {
  if (!value) throw new Error("시각을 입력해 주세요.");
  const date = new Date(`${value}Z`);
  if (Number.isNaN(date.getTime())) throw new Error("시각 형식이 올바르지 않습니다.");
  return date.toISOString();
}

function relativeTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "방금 전";
  const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return "방금 전";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}분 전`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}시간 전`;
  return formatDate(value);
}

const labels = {
  true_positive: "악성",
  false_positive: "정상",
  inconclusive: "판단 보류",
  pending: "분석 중",
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  new: "신규",
  triage: "검토 중",
  escalated: "에스컬레이션",
  resolved: "처리 완료",
  unreviewed: "미검토",
};

function badge(value, fallback = "—") {
  const safe = String(value || "unreviewed").replace(/[^a-z_]/g, "");
  return `<span class="badge ${safe}">${escapeHtml(labels[value] || fallback)}</span>`;
}

function environmentLabel(value) {
  const match = String(value || "").match(/^set(\d+)$/i);
  return match ? `Windows 엔드포인트 ${match[1]}` : String(value || "Windows 엔드포인트");
}

function datasetOptions(includeAll, allLabel) {
  const first = includeAll ? `<option value="all">${allLabel}</option>` : "";
  return first + state.datasets.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.label)} · ${item.incidents}건</option>`).join("");
}

function fillDatasetSelect(selector, includeAll, allLabel) {
  const element = $(selector);
  const current = element.value;
  element.innerHTML = datasetOptions(includeAll, allLabel);
  const values = [...element.options].map((option) => option.value);
  element.value = values.includes(current) ? current : (includeAll ? "all" : values[0] || "");
}

function populateDatasetSelectors() {
  fillDatasetSelect("#overviewDataset", true, "전체 환경");
  fillDatasetSelect("#incidentDatasetFilter", true, "전체 환경");
  fillDatasetSelect("#logDataset", false, "");
}

async function api(path, options = {}) {
  const headers = { Accept: "application/json", ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  if (state.csrf && !["GET", "HEAD"].includes(options.method || "GET")) headers["X-CSRF-Token"] = state.csrf;
  const response = await fetch(path, { credentials: "same-origin", ...options, headers });
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const error = new Error(payload?.error || `요청 실패 (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

function toast(message, error = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error", error);
  element.classList.remove("hidden");
  clearTimeout(element._timer);
  element._timer = setTimeout(() => element.classList.add("hidden"), 3200);
}

function showApp() {
  $("#loginScreen").classList.add("hidden");
  $("#appShell").classList.remove("hidden");
}

function showLogin() {
  $("#appShell").classList.add("hidden");
  $("#loginScreen").classList.remove("hidden");
  $("#password").focus();
}

async function checkSession() {
  try {
    const session = await api("/api/session");
    state.csrf = session.csrf;
    state.username = session.username;
    showApp();
    await loadAll();
  } catch (error) {
    showLogin();
  }
}

async function handleLogin(event) {
  event.preventDefault();
  const button = $("#loginForm button");
  const errorElement = $("#loginError");
  button.disabled = true;
  button.querySelector("span").textContent = "확인 중…";
  errorElement.textContent = "";
  try {
    const session = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ username: $("#username").value, password: $("#password").value }),
    });
    state.csrf = session.csrf;
    state.username = session.username;
    $("#password").value = "";
    showApp();
    await loadAll();
  } catch (error) {
    errorElement.textContent = error.message;
  } finally {
    button.disabled = false;
    button.querySelector("span").textContent = "로그인";
  }
}

async function logout() {
  try { await api("/api/logout", { method: "POST" }); } catch (_) {}
  state.csrf = "";
  clearInterval(state.refreshTimer);
  stopLiveLogs();
  stopTrendPolling();
  showLogin();
}

async function loadAll(silent = false) {
  const refresh = $("#refreshButton svg");
  if (!silent) refresh.style.animation = "spin .8s linear infinite";
  try {
    const overviewParams = buildTrendParams();
    const [overviewData, incidentData, datasetData] = await Promise.all([
      api(`/api/overview?${overviewParams.toString()}`),
      api("/api/incidents?page_size=100&dataset=all"),
      api("/api/datasets"),
    ]);
    state.overview = overviewData;
    state.incidents = incidentData.items;
    state.datasets = datasetData.items || [];
    populateDatasetSelectors();
    initializeTrendInputs();
    renderOverview();
    renderIncidentList();
    $("#lastUpdated").textContent = `${relativeTime(overviewData.generated_at)} 업데이트`;
    if (overviewData.load_errors?.length) toast(`일부 데이터 원본을 읽지 못했습니다 (${overviewData.load_errors.length})`, true);
  } catch (error) {
    if (error.status === 401) return showLogin();
    toast(error.message, true);
  } finally {
    refresh.style.animation = "";
  }
}

function renderOverview() {
  const data = state.overview;
  if (!data) return;
  $("#metricTotal").textContent = data.total;
  $("#metricUnreviewed").textContent = `미검토 ${data.unreviewed}건`;
  $("#metricMalicious").textContent = data.true_positive;
  $("#metricInconclusive").textContent = data.inconclusive;
  $("#metricHosts").textContent = data.affected_hosts;
  $("#metricAnalyzing").textContent = `분석 중 ${data.analyzing}건`;
  $("#navIncidentCount").textContent = data.total;
  renderTrend(data.trend || []);
  $("#trendRangeLabel").textContent = data.mode === "realtime"
    ? `실시간 · 최근 1시간 · 사건 ${data.total}건`
    : `${formatUtc(data.start)} ~ ${formatUtc(data.end)} · 사건 ${data.total}건`;
  renderSeverity(data.severity || {}, data.total);
  $("#recentTable").innerHTML = data.recent?.length
    ? data.recent.map((item) => incidentRow(item, true)).join("")
    : `<tr><td colspan="7"><div class="empty-state">표시할 사건이 없습니다.</div></td></tr>`;
  bindRows($("#recentTable"));
}

function renderTrend(items) {
  const container = $("#trendChart");
  if (!items.length) {
    container.innerHTML = `<div class="empty-state">탐지 흐름 데이터가 없습니다.</div>`;
    return;
  }
  const max = Math.max(1, ...items.map((item) => (item.true_positive || 0) + (item.inconclusive || 0)));
  container.innerHTML = items.map((item) => {
    const malicious = Math.max(3, ((item.true_positive || 0) / max) * 150);
    const uncertain = Math.max(item.inconclusive ? 3 : 0, ((item.inconclusive || 0) / max) * 150);
    return `<div class="trend-column" title="${escapeHtml(item.time)} · 악성 ${item.true_positive || 0}, 보류 ${item.inconclusive || 0}">
      <div class="trend-bars"><i class="trend-bar malicious" style="height:${malicious}px"></i><i class="trend-bar uncertain" style="height:${uncertain}px"></i></div>
      <span class="trend-label">${escapeHtml(item.time)}</span>
    </div>`;
  }).join("");
}

function trendMode() {
  return $("#trendMode")?.value || "realtime";
}

function initializeTrendInputs() {
  if ($("#trendRangeStart").value) return;
  const dataset = $("#overviewDataset").value || "all";
  const timestamps = state.incidents
    .filter((item) => dataset === "all" || item.dataset === dataset)
    .map((item) => new Date(item.timestamp))
    .filter((date) => !Number.isNaN(date.getTime()))
    .sort((left, right) => left - right);
  if (!timestamps.length) return;
  const first = timestamps[0].toISOString();
  const lastDate = timestamps[timestamps.length - 1];
  const defaultEnd = Math.min(lastDate.getTime(), timestamps[0].getTime() + (5 * 60 * 60 * 1000));
  const last = new Date(Math.ceil(defaultEnd / 1000) * 1000).toISOString();
  $("#trendRangeStart").value = isoToUtcInput(first);
  $("#trendRangeEnd").value = isoToUtcInput(last);
  $("#trendDurationStart").value = isoToUtcInput(first);
}

function buildTrendParams() {
  const mode = trendMode();
  const params = new URLSearchParams({ mode, dataset: $("#overviewDataset").value || "all" });
  if (mode === "range") {
    params.set("start", utcInputToIso($("#trendRangeStart").value));
    params.set("end", utcInputToIso($("#trendRangeEnd").value));
  } else if (mode === "duration") {
    params.set("start", utcInputToIso($("#trendDurationStart").value));
    params.set("amount", $("#trendDurationAmount").value);
    params.set("unit", $("#trendDurationUnit").value);
  }
  return params;
}

function stopTrendPolling() {
  if (state.trendTimer) clearInterval(state.trendTimer);
  state.trendTimer = null;
}

function startTrendPolling() {
  stopTrendPolling();
  if (state.view !== "overview" || trendMode() !== "realtime") return;
  state.trendTimer = setInterval(() => {
    if (!document.hidden && state.view === "overview") loadTrend(true);
  }, 5000);
}

function updateTrendTimeFields() {
  const mode = trendMode();
  const needsForm = mode === "range" || mode === "duration";
  $("#trendTimeForm").classList.toggle("hidden", !needsForm);
  $$(".trend-mode-fields").forEach((item) => item.classList.toggle("active", item.dataset.trendFields === mode));
  stopTrendPolling();
  if (!needsForm) loadTrend();
}

async function loadTrend(silent = false) {
  if (state.trendLoading) return;
  state.trendLoading = true;
  const button = $("#trendTimeForm .primary-button");
  if (!silent && button && !$("#trendTimeForm").classList.contains("hidden")) {
    button.disabled = true;
    button.textContent = "적용 중…";
  }
  try {
    const result = await api(`/api/overview?${buildTrendParams().toString()}`);
    state.overview = result;
    renderOverview();
    $("#lastUpdated").textContent = `${relativeTime(result.generated_at)} 업데이트`;
    if (result.mode === "realtime") startTrendPolling();
  } catch (error) {
    if (error.status === 401) return showLogin();
    toast(error.message, true);
    stopTrendPolling();
  } finally {
    state.trendLoading = false;
    if (!silent && button) {
      button.disabled = false;
      button.textContent = "적용";
    }
  }
}

function renderSeverity(values, total) {
  const order = ["critical", "high", "medium", "low"];
  const colors = { critical: "#bd3d46", high: "#d68635", medium: "#3970a3", low: "#83949b" };
  let cursor = 0;
  const stops = [];
  order.forEach((key) => {
    const ratio = total ? ((values[key] || 0) / total) * 100 : 0;
    stops.push(`${colors[key]} ${cursor}% ${cursor + ratio}%`);
    cursor += ratio;
  });
  const donut = $("#severityDonut");
  donut.style.background = total ? `conic-gradient(${stops.join(",")})` : "#e8edef";
  donut.querySelector("strong").textContent = total;
  $("#severityLegend").innerHTML = order.map((key) => `<div class="severity-item"><i style="background:${colors[key]}"></i><span>${labels[key]}</span><strong>${values[key] || 0}</strong></div>`).join("");
}

function incidentRow(item, compact = false) {
  const cells = compact
    ? `<td><div class="incident-name"><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.id)} · Alert ${item.alert_count}개</small></div></td>
       <td class="host-cell">${escapeHtml(item.host)}</td><td>${formatDate(item.timestamp)}</td><td>${badge(item.severity)}</td><td>${badge(item.ai_verdict)}</td><td>${badge(item.workflow_status)}</td>`
    : `<td>${badge(item.severity)}</td><td><div class="incident-name"><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.id)} · ${escapeHtml(item.source)}</small></div></td>
       <td class="host-cell">${escapeHtml(item.host)}</td><td>${formatDate(item.timestamp)}</td><td>${badge(item.ai_verdict)}</td><td>${badge(item.analyst_verdict)}</td><td>${badge(item.workflow_status)}</td>`;
  return `<tr data-incident-id="${escapeHtml(item.id)}">${cells}<td><button class="row-button" aria-label="사건 열기"><svg><use href="#i-chevron"/></svg></button></td></tr>`;
}

function bindRows(root) {
  $$('tr[data-incident-id]', root).forEach((row) => row.addEventListener("click", () => openIncident(row.dataset.incidentId)));
}

function renderIncidentList() {
  const q = $("#incidentSearch").value.trim().toLowerCase();
  const verdict = $("#verdictFilter").value;
  const severity = $("#severityFilter").value;
  const workflow = $("#workflowFilter").value;
  const dataset = $("#incidentDatasetFilter").value;
  const filtered = state.incidents.filter((item) => {
    const haystack = `${item.id} ${item.title} ${item.host} ${item.summary}`.toLowerCase();
    return (!q || haystack.includes(q)) && (verdict === "all" || item.ai_verdict === verdict)
      && (severity === "all" || item.severity === severity) && (workflow === "all" || item.workflow_status === workflow)
      && (dataset === "all" || item.dataset === dataset);
  });
  $("#incidentTotal").textContent = filtered.length;
  $("#incidentTable").innerHTML = filtered.map((item) => incidentRow(item)).join("");
  $("#listEmpty").classList.toggle("hidden", filtered.length > 0);
  bindRows($("#incidentTable"));
}

function selectedTimeMode() {
  return $("input[name=time_mode]:checked")?.value || "realtime";
}

function setTimeMode(mode) {
  $$(".time-mode").forEach((item) => item.classList.toggle("active", item.querySelector("input").value === mode));
  $$(".mode-fields").forEach((item) => item.classList.toggle("active", item.dataset.timeFields === mode));
  $("#liveState").classList.toggle("hidden", mode !== "realtime");
  if (mode !== "realtime") stopLiveLogs();
}

async function initializeLogs() {
  if (!state.logMeta) {
    try {
      const dataset = $("#logDataset").value || "set01";
      state.logMeta = await api(`/api/logs/meta?dataset=${encodeURIComponent(dataset)}`);
      const { first, last, hosts = [] } = state.logMeta;
      $("#logAvailableRange").textContent = first && last
        ? `${formatUtc(first)} ~ ${formatUtc(last)}` : "저장된 로그 없음";
      $("#logHost").innerHTML = `<option value="">전체 호스트</option>${hosts.map((host) => `<option value="${escapeHtml(host)}">${escapeHtml(host)}</option>`).join("")}`;
      if (first && last) {
        $("#rangeStart").value = isoToUtcInput(first);
        $("#rangeEnd").value = isoToUtcInput(last);
        $("#durationStart").value = isoToUtcInput(first);
      }
    } catch (error) {
      $("#logAvailableRange").textContent = "범위 확인 실패";
      toast(error.message, true);
    }
  }
  if (!state.logsLoaded) await loadLogs();
}

function buildLogParams() {
  const mode = selectedTimeMode();
  const params = new URLSearchParams({
    mode,
    size: $("#logSize").value,
    dataset: $("#logDataset").value || "set01",
  });
  if (mode === "range") {
    params.set("start", utcInputToIso($("#rangeStart").value));
    params.set("end", utcInputToIso($("#rangeEnd").value));
  } else if (mode === "duration") {
    params.set("start", utcInputToIso($("#durationStart").value));
    params.set("amount", $("#durationAmount").value);
    params.set("unit", $("#durationUnit").value);
  }
  if ($("#logHost").value) params.set("host", $("#logHost").value);
  if ($("#logEventCode").value.trim()) params.set("event_code", $("#logEventCode").value.trim());
  if ($("#logKeyword").value.trim()) params.set("q", $("#logKeyword").value.trim());
  return params;
}

function logEventTitle(item) {
  return item.process?.name || item.action || item.file_path || item.registry_path || item.provider || "Windows 이벤트";
}

function logEventDetail(item) {
  return item.process?.command_line || item.message || item.file_path || item.registry_path || "상세 정보 없음";
}

function renderLogs(result) {
  state.logsLoaded = true;
  $("#logTotal").textContent = Number(result.total || 0).toLocaleString("ko-KR");
  $("#logReturned").textContent = Number(result.returned || 0).toLocaleString("ko-KR");
  $("#logTook").textContent = Number(result.took_ms || 0).toLocaleString("ko-KR");
  $("#logQueryRange").textContent = `${environmentLabel(result.dataset)} · ${formatUtc(result.start)} ~ ${formatUtc(result.end)} · UTC${result.total > result.returned ? ` · 최신 ${result.returned}건 표시` : ""}`;
  const body = $("#logTable");
  if (!result.events?.length) {
    body.innerHTML = `<tr><td colspan="7"><div class="empty-state">선택한 시간과 조건에 맞는 로그가 없습니다.</div></td></tr>`;
    if (state.pendingLogTarget) {
      toast("동일 시각의 원본 로그를 찾지 못했습니다. 적용된 조회 조건을 확인해 주세요.", true);
      state.pendingLogTarget = null;
    }
    return;
  }
  const target = state.pendingLogTarget;
  let targetIndex = -1;
  if (target) {
    let nearestDistance = Number.POSITIVE_INFINITY;
    result.events.forEach((item, index) => {
      if (String(item.host || "") !== String(target.host || "")) return;
      if (String(item.event_code || "") !== String(target.eventCode || "")) return;
      if (target.entityId && item.process?.entity_id && item.process.entity_id !== target.entityId) return;
      const distance = Math.abs(new Date(item.timestamp).getTime() - new Date(target.timestamp).getTime());
      if (distance < nearestDistance) {
        nearestDistance = distance;
        targetIndex = index;
      }
    });
    if (nearestDistance > 2000) targetIndex = -1;
  }
  body.innerHTML = result.events.map((item, index) => `<tr class="log-row${index === targetIndex ? " evidence-target" : ""}" data-log-row="${index}">
      <td class="log-time">${escapeHtml(formatUtc(item.timestamp))}</td>
      <td class="host-cell">${escapeHtml(item.host || "—")}</td>
      <td><span class="event-code">${escapeHtml(item.event_code || "—")}</span></td>
      <td class="log-channel">${escapeHtml(item.channel || item.provider || "—")}</td>
      <td><div class="log-event"><strong>${escapeHtml(logEventTitle(item))}</strong><small>${escapeHtml(item.process?.executable || item.action || "")}</small></div></td>
      <td><p class="log-message">${escapeHtml(logEventDetail(item))}</p></td>
      <td><button class="row-button" type="button" aria-label="원본 로그 보기"><svg><use href="#i-chevron"/></svg></button></td>
    </tr><tr class="log-raw-row hidden" data-log-detail="${index}"><td colspan="7"><div class="log-raw-head"><span>${escapeHtml(item.index)} · ${escapeHtml(item.id)}</span><button type="button" class="small-action copy-log" data-copy-log="${index}">JSON 복사</button></div><pre class="raw-event">${escapeHtml(JSON.stringify(item.raw || {}, null, 2))}</pre></td></tr>`).join("");
  $$('tr[data-log-row]', body).forEach((row) => row.addEventListener("click", () => {
    const detail = $(`tr[data-log-detail="${row.dataset.logRow}"]`, body);
    detail.classList.toggle("hidden");
    row.classList.toggle("expanded", !detail.classList.contains("hidden"));
  }));
  $$(".copy-log", body).forEach((button) => button.addEventListener("click", async (event) => {
    event.stopPropagation();
    const item = result.events[Number(button.dataset.copyLog)];
    try {
      await navigator.clipboard.writeText(JSON.stringify(item.raw || {}, null, 2));
      toast("원본 로그 JSON을 복사했습니다.");
    } catch (_) {
      toast("브라우저에서 클립보드 접근을 허용해 주세요.", true);
    }
  }));
  if (target) {
    if (targetIndex >= 0) {
      const row = $(`tr[data-log-row="${targetIndex}"]`, body);
      const detail = $(`tr[data-log-detail="${targetIndex}"]`, body);
      row.classList.add("expanded");
      detail.classList.remove("hidden");
      requestAnimationFrame(() => row.scrollIntoView({ behavior: "smooth", block: "center" }));
      toast("선택한 증거 로그의 원본 이벤트로 이동했습니다.");
    } else {
      toast("동일 시각의 원본 로그를 찾지 못했습니다. 적용된 조회 조건을 확인해 주세요.", true);
    }
    state.pendingLogTarget = null;
  }
}

function stopLiveLogs() {
  if (state.logTimer) clearInterval(state.logTimer);
  state.logTimer = null;
}

function startLiveLogs() {
  stopLiveLogs();
  if (state.view !== "logs" || selectedTimeMode() !== "realtime") return;
  state.logTimer = setInterval(() => {
    if (!document.hidden && state.view === "logs") loadLogs(true);
  }, 5000);
}

async function loadLogs(silent = false) {
  if (state.logLoading) return;
  state.logLoading = true;
  const button = $("#logSearchButton");
  if (!silent) {
    button.disabled = true;
    button.querySelector("span").textContent = "조회 중…";
  }
  try {
    const result = await api(`/api/logs?${buildLogParams().toString()}`);
    renderLogs(result);
    if (selectedTimeMode() === "realtime") startLiveLogs();
  } catch (error) {
    if (error.status === 401) return showLogin();
    $("#logTable").innerHTML = `<tr><td colspan="7"><div class="empty-state">${escapeHtml(error.message)}</div></td></tr>`;
    toast(error.message, true);
    stopLiveLogs();
  } finally {
    state.logLoading = false;
    if (!silent) {
      button.disabled = false;
      button.querySelector("span").textContent = "로그 조회";
    }
  }
}

function showView(name, deferLogs = false) {
  state.view = name;
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `${name}View`));
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  if (name === "incidents") renderIncidentList();
  if (name === "logs" && !deferLogs) initializeLogs();
  else stopLiveLogs();
  if (name === "overview" && trendMode() === "realtime") loadTrend(true);
  else if (name !== "overview") stopTrendPolling();
  if (window.innerWidth <= 820) $(".sidebar").classList.remove("open");
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function openIncident(id) {
  const drawer = $("#incidentDrawer");
  $("#drawerBackdrop").classList.remove("hidden");
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  $("#drawerId").textContent = id;
  $("#drawerTitle").textContent = "사건 정보를 불러오는 중…";
  $("#drawerContent").innerHTML = `<div class="empty-state">AI 조사 결과를 불러오는 중입니다.</div>`;
  try {
    const incident = await api(`/api/incidents/${encodeURIComponent(id)}`);
    state.selected = incident;
    renderDrawer(incident);
  } catch (error) {
    $("#drawerContent").innerHTML = `<div class="empty-state">${escapeHtml(error.message)}</div>`;
  }
}

function closeDrawer() {
  const drawer = $("#incidentDrawer");
  drawer.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  setTimeout(() => $("#drawerBackdrop").classList.add("hidden"), 260);
  state.selected = null;
}

function timelineItems(incident) {
  if (incident.evidence?.length) return incident.evidence.map((item) => ({
    timestamp: item.timestamp,
    code: item.event_code,
    host: item.host || incident.host,
    documentId: item.document_id,
    indexName: item.index_name || incident.index,
    entityId: item.process?.entity_id,
    linkedIncidentId: item.linked_incident_id,
    title: item.process?.name || item.action || item.description || `Event ${item.event_code || ""}`,
    detail: item.process?.command_line || item.file?.path || item.registry?.path || item.description || item.message,
  }));
  return (incident.timeline || []).map((item) => ({
    timestamp: item.timestamp,
    code: item.event_code,
    host: incident.host,
    indexName: incident.index,
    title: item.description || "관련 이벤트",
    detail: "",
  }));
}

async function openEvidenceLog(incident, item) {
  const timestamp = new Date(item.timestamp);
  if (Number.isNaN(timestamp.getTime())) {
    toast("이 증거에는 이동할 수 있는 시각 정보가 없습니다.", true);
    return;
  }
  const dataset = incident.dataset || "set01";
  closeDrawer();
  stopLiveLogs();
  if ($("#logDataset").value !== dataset) {
    $("#logDataset").value = dataset;
    state.logMeta = null;
  }
  state.logsLoaded = true;
  showView("logs", true);
  await initializeLogs();
  const rangeInput = $('input[name="time_mode"][value="range"]');
  rangeInput.checked = true;
  setTimeMode("range");
  $("#rangeStart").value = isoToUtcInput(new Date(timestamp.getTime() - 1000));
  $("#rangeEnd").value = isoToUtcInput(new Date(timestamp.getTime() + 2000));
  $("#logHost").value = item.host || incident.host || "";
  $("#logEventCode").value = item.code || "";
  $("#logKeyword").value = "";
  state.pendingLogTarget = {
    timestamp: item.timestamp,
    host: item.host || incident.host,
    eventCode: item.code,
    entityId: item.entityId,
  };
  state.logsLoaded = false;
  await loadLogs();
}

function listSection(title, icon, items, className = "") {
  if (!items?.length) return "";
  return `<section class="detail-section"><h4><svg><use href="#${icon}"/></svg>${escapeHtml(title)}</h4><ul class="finding-list ${className}">${items.map((item) => `<li>${escapeHtml(typeof item === "string" ? item : item.description || JSON.stringify(item))}</li>`).join("")}</ul></section>`;
}

function alertField(label, value, monospace = false) {
  const display = value === null || value === undefined || value === "" ? "—" : value;
  return `<div class="alert-field"><span>${escapeHtml(label)}</span><strong class="${monospace ? "mono" : ""}">${escapeHtml(display)}</strong></div>`;
}

function alertMessage(message) {
  if (!message) return `<div class="alert-empty">원본 이벤트 메시지가 없습니다.</div>`;
  const lines = String(message).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const parsed = lines.map((line) => {
    const match = line.match(/^([^:]{1,48}):\s*(.*)$/);
    return match ? { key: match[1], value: match[2] } : null;
  });
  if (parsed.filter(Boolean).length >= 2) {
    return `<div class="alert-message-list">${parsed.map((item, index) => item
      ? `<div><span>${escapeHtml(item.key)}</span><code>${escapeHtml(item.value || "—")}</code></div>`
      : `<p>${escapeHtml(lines[index])}</p>`).join("")}</div>`;
  }
  return `<pre class="alert-message-plain">${escapeHtml(message)}</pre>`;
}

function rawAlertSection(incident) {
  const event = incident.event || {};
  const rawAlert = incident.raw_alert || event;
  return `<section class="detail-section alert-source-section">
    <div class="section-heading-row"><h4><svg><use href="#i-note"/></svg>원본 Alert 로그</h4><button id="copyAlertJson" class="small-action" type="button">JSON 복사</button></div>
    <p class="section-description">탐지를 발생시킨 원본 이벤트의 주요 정보입니다.</p>
    <div class="alert-field-grid">
      ${alertField("발생 시각", formatDate(event.timestamp, true))}
      ${alertField("호스트", event.host)}
      ${alertField("이벤트 ID", event.event_code, true)}
      ${alertField("채널", event.channel)}
      ${alertField("Elasticsearch 인덱스", event.index, true)}
      ${alertField("문서 ID", event.document_id, true)}
    </div>
    <div class="alert-message-block"><span class="block-label">이벤트 메시지</span>${alertMessage(event.message)}</div>
    <details class="raw-json-details"><summary>전체 Alert JSON 보기</summary><pre class="raw-event">${escapeHtml(JSON.stringify(rawAlert, null, 2))}</pre></details>
  </section>`;
}

function renderDrawer(incident) {
  $("#drawerId").textContent = incident.id;
  $("#drawerTitle").textContent = incident.title;
  const timeline = timelineItems(incident);
  const rules = incident.rules.map((rule) => `<div class="rule-item"><svg><use href="#i-rule"/></svg><div><strong>${escapeHtml(rule.title)}</strong><small>${escapeHtml(rule.id)}</small></div>${badge(rule.level)}</div>`).join("");
  const techniques = incident.techniques?.length ? `<div class="tag-list">${incident.techniques.map((item) => `<span class="tag">${escapeHtml(item)}</span>`).join("")}</div>` : `<p>연결된 ATT&amp;CK 기술 정보가 없습니다.</p>`;
  const timelineHtml = timeline.length ? `<div class="timeline">${timeline.map((item, index) => `<div class="timeline-item"><span class="timeline-dot"></span><div class="timeline-card-wrap"><button class="timeline-card timeline-log-link" type="button" data-evidence-index="${index}"><time>${formatDate(item.timestamp, true)} · Event ${escapeHtml(item.code || "—")}</time><strong>${escapeHtml(item.title)}</strong>${item.detail ? `<p>${escapeHtml(item.detail)}</p>` : ""}<span class="timeline-action">원본 로그 보기</span></button>${item.linkedIncidentId ? `<button class="timeline-alert-link" type="button" data-linked-incident="${escapeHtml(item.linkedIncidentId)}">연결 Alert 보기</button>` : ""}</div></div>`).join("")}</div>` : `<p>표시할 관련 로그가 없습니다.</p>`;
  const provenanceNotice = incident.result_origin === "code_fallback" ? `<p class="muted">이 결과는 모델 응답 오류 후 코드 기반 안전 판정으로 생성되었습니다.</p>` : "";
  $("#drawerContent").innerHTML = `
    <section class="incident-hero">
      <div class="incident-hero-top"><div>${badge(incident.ai_verdict)}<h3>${escapeHtml(incident.summary)}</h3><p>${escapeHtml(incident.investigation || "Sigma 탐지 결과와 관련 로그를 바탕으로 생성된 AI 조사 결과입니다.")}</p></div><div class="risk-score"><strong>${incident.risk_score}</strong><span>RISK SCORE</span></div></div>
      <div class="incident-meta"><div><span>관제 환경</span><strong>${escapeHtml(environmentLabel(incident.dataset))}</strong></div><div><span>호스트</span><strong>${escapeHtml(incident.host)}</strong></div><div><span>발생 시각</span><strong>${formatDate(incident.timestamp, true)}</strong></div><div><span>분석 상태</span><strong>${incident.analysis_status === "complete" ? "분석 완료" : "분석 중"}</strong></div></div>
      <div class="incident-report-action"><a class="report-button" href="/api/incidents/${encodeURIComponent(incident.id)}/report.html" download><svg><use href="#i-download"/></svg>HTML 보고서 내보내기</a></div>
    </section>
    <section class="detail-section"><h4><svg><use href="#i-rule"/></svg>탐지 정보</h4><div class="rule-list">${rules}</div><div class="tag-list" style="margin-top:12px">${techniques}</div><p class="muted">${incident.alert_count > 1 ? `동일 사건으로 묶인 Alert ${incident.alert_count}개` : "단일 Alert 사건"} · ${escapeHtml(incident.source)}</p></section>
    <section class="detail-section"><h4><svg><use href="#i-clock"/></svg>관련 로그 타임라인</h4><p class="section-description">사건 분석에 사용된 증거 로그입니다. 각 항목이 별도의 악성 판정을 의미하지는 않습니다.</p>${timelineHtml}</section>
    ${listSection("확인된 근거", "i-check", incident.findings)}
    ${listSection("분석 한계", "i-alert", incident.limitations, "warning")}
    ${listSection("권고 대응", "i-shield", incident.recommendations)}
    <section class="detail-section"><h4><svg><use href="#i-user"/></svg>담당자 검토</h4>${provenanceNotice}
      <form id="reviewForm" class="review-form">
        <label>처리 상태<select name="workflow_status"><option value="new">신규</option><option value="triage">검토 중</option><option value="escalated">에스컬레이션</option><option value="resolved">처리 완료</option></select></label>
        <label>최종 판정<select name="analyst_verdict"><option value="unreviewed">미검토</option><option value="true_positive">악성</option><option value="false_positive">정상</option><option value="inconclusive">판단 보류</option></select></label>
        <label>담당자<input name="assignee" maxlength="100" value="${escapeHtml(incident.assignee)}" placeholder="담당자 이름"></label>
        <label class="full">분석 메모<textarea name="note" maxlength="5000" placeholder="조치 내용과 판단 근거를 기록하세요.">${escapeHtml(incident.note)}</textarea></label>
        <div class="review-actions"><button class="primary-button" type="submit">검토 저장</button></div>
      </form>
    </section>
    ${rawAlertSection(incident)}`;
  const form = $("#reviewForm");
  form.workflow_status.value = incident.workflow_status;
  form.analyst_verdict.value = incident.analyst_verdict;
  form.addEventListener("submit", saveReview);
  $$('[data-evidence-index]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => {
    openEvidenceLog(incident, timeline[Number(button.dataset.evidenceIndex)]);
  }));
  $$('[data-linked-incident]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => {
    openIncident(button.dataset.linkedIncident);
  }));
  $("#copyAlertJson").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(incident.raw_alert || incident.event || {}, null, 2));
      toast("원본 Alert JSON을 복사했습니다.");
    } catch (_) {
      toast("브라우저에서 클립보드 접근을 허용해 주세요.", true);
    }
  });
}

async function saveReview(event) {
  event.preventDefault();
  if (!state.selected) return;
  const form = new FormData(event.currentTarget);
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  button.textContent = "저장 중…";
  try {
    await api(`/api/incidents/${state.selected.id}/review`, {
      method: "PATCH",
      body: JSON.stringify(Object.fromEntries(form.entries())),
    });
    toast("담당자 검토 내용을 저장했습니다.");
    await loadAll(true);
    const refreshed = await api(`/api/incidents/${state.selected.id}`);
    state.selected = refreshed;
    renderDrawer(refreshed);
  } catch (error) {
    toast(error.message, true);
    button.disabled = false;
    button.textContent = "검토 저장";
  }
}

function bindEvents() {
  $("#loginForm").addEventListener("submit", handleLogin);
  $("#logoutButton").addEventListener("click", logout);
  $("#userMenu").addEventListener("click", () => $("#logoutButton").classList.toggle("hidden"));
  $("#refreshButton").addEventListener("click", async () => {
    if (state.view === "logs") return loadLogs();
    await loadAll();
  });
  $("#mobileMenu").addEventListener("click", () => $(".sidebar").classList.toggle("open"));
  $$("[data-view], [data-view-link]").forEach((element) => element.addEventListener("click", () => showView(element.dataset.view || element.dataset.viewLink)));
  ["#incidentSearch", "#incidentDatasetFilter", "#verdictFilter", "#severityFilter", "#workflowFilter"].forEach((selector) => $(selector).addEventListener(selector.includes("Search") ? "input" : "change", renderIncidentList));
  $("#globalSearch").addEventListener("input", (event) => { $("#incidentSearch").value = event.target.value; if (event.target.value) showView("incidents"); renderIncidentList(); });
  $$("input[name=time_mode]").forEach((input) => input.addEventListener("change", () => setTimeMode(input.value)));
  $("#trendMode").addEventListener("change", updateTrendTimeFields);
  $("#overviewDataset").addEventListener("change", async () => {
    $("#trendMode").value = "realtime";
    updateTrendTimeFields();
    $("#trendRangeStart").value = "";
    $("#trendRangeEnd").value = "";
    $("#trendDurationStart").value = "";
    await loadAll();
  });
  $("#trendTimeForm").addEventListener("submit", (event) => { event.preventDefault(); loadTrend(); });
  $("#logDataset").addEventListener("change", () => {
    state.logMeta = null;
    state.logsLoaded = false;
    stopLiveLogs();
    initializeLogs();
  });
  $("#logSearchForm").addEventListener("submit", (event) => { event.preventDefault(); loadLogs(); });
  $("#closeDrawer").addEventListener("click", closeDrawer);
  $("#drawerBackdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDrawer();
    if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) { event.preventDefault(); $("#globalSearch").focus(); }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  checkSession();
  state.refreshTimer = setInterval(() => {
    if (document.hidden || $("#appShell").classList.contains("hidden") || state.view === "logs") return;
    if (state.view === "overview" && trendMode() !== "realtime") return;
    loadAll(true);
  }, 30000);
});
