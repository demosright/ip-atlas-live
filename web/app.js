"use strict";

const $ = (id) => document.getElementById(id);
const displayNames = new Intl.DisplayNames(["zh-CN"], { type: "region" });
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
});
let currentReport = null;
let liveReport = null;
let liveSafety = null;
let activeLookup = null;
let activeLive = null;
let autoTimer = null;
let countdownTimer = null;
let nextRunAt = 0;
let liveHistory = [];
let signalGroup = "reputation";
let measurement = null;
let activeProbe = null;
let priorPrintState = null;

function node(tag, cls, value) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (value !== null && value !== undefined) el.textContent = value;
  return el;
}

function timeText(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.getFullYear() + "/" + dateFormat.format(date);
}

function countryText(code) {
  return code ? (displayNames.of(code) || code) + " " + code : "未知";
}

function modeText(kind) {
  return { example: "公开示例", manual: "指定地址", self: "本机实时出口" }[kind];
}

function showMessage(id, message) {
  $(id).textContent = message;
  $(id).hidden = !message;
}

function setExports(enabled) {
  $("download").disabled = !enabled;
  $("print").disabled = !enabled;
}

async function resource(url, { signal, timeout = 6000, binary = false, expected = 200, method = "GET", headers } = {}) {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  const timer = setTimeout(cancel, timeout);
  signal?.addEventListener("abort", cancel, { once: true });
  if (signal?.aborted) cancel();
  try {
    const response = await fetch(url, { signal: controller.signal, cache: "no-store", credentials: "omit", method, headers,
      referrerPolicy: "no-referrer" });
    if (response.status !== expected) {
      let message = "请求失败（HTTP " + response.status + "）";
      if (url.startsWith("/api/")) {
        const data = await response.json().catch(() => ({}));
        message = data.error || message;
      }
      throw new Error(message);
    }
    return binary ? await response.arrayBuffer() : await response.json();
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
  }
}

function displayMap(report) {
  const canvas = $("locator");
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  const place = report?.locations?.find((entry) => entry.latitude != null && entry.longitude != null);
  if (!place || place.latitude < -60 || place.latitude > 84 || report.comparison.state === "conflict") {
    $("map-caption").textContent = report ? "无可标注的参考位置" : "等待定位数据";
    return;
  }
  const x = (place.longitude + 180) / 360 * (canvas.width - 1);
  const y = (84 - place.latitude) / 144 * (canvas.height - 1);
  ctx.strokeStyle = "#c1f8b6";
  ctx.lineWidth = 2;
  ctx.fillStyle = "rgba(192,249,176,.13)";
  ctx.beginPath();
  ctx.arc(x, y, 19, 0, Math.PI * 2);
  ctx.fill(); ctx.stroke();
  ctx.beginPath();
  ctx.arc(x, y, 6.8, 0, Math.PI * 2);
  ctx.fillStyle = "#e0ffd0";
  ctx.fill();
  ctx.beginPath();
  ctx.moveTo(x - 27, y); ctx.lineTo(x - 19, y);
  ctx.moveTo(x + 19, y); ctx.lineTo(x + 27, y);
  ctx.moveTo(x, y - 27); ctx.lineTo(x, y - 19);
  ctx.moveTo(x, y + 19); ctx.lineTo(x, y + 27);
  ctx.stroke();
  const label = [place.city, place.country].filter(Boolean).join(" · ");
  $("map-caption").textContent = "数据库参考位置" + (label ? "  /  " + label : "");
}

function fact(label, value, mono = false) {
  const row = node("div");
  row.append(node("dt", "", label), node("dd", mono ? "mono" : "", value || "未知"));
  return row;
}

function setFacts(report) {
  const facts = $("network-facts");
  const geo = $("geo-rows");
  facts.replaceChildren();
  geo.replaceChildren();
  $("geo-detail").hidden = !report?.public;
  if (!report) {
    facts.append(fact("地址信息", "正在查询…"));
    return;
  }
  if (!report.public) {
    facts.append(fact("地址范围", report.scope), fact("检测方式", "本地地址分类"));
    return;
  }
  const net = report.network;
  const route = report.routing;
  const origins = (route.origins || []).map((item) => "AS" + item.asn);
  const locs = report.locations;
  const countries = report.comparison.located.map(countryText).join(" / ");
  let location = countries || "未知";
  if (locs.length && locs[0].city) location += " · " + locs[0].city;
  const reg = report.registrations.map((r) => [r.rir, r.country].filter(Boolean).join(" / ")).join(" · ");
  if (report.comparison.located.length > 1) location = "来源分歧 · " + countries;
  const prefix = route.announced === false ? "RIPE RIS 未观测到公告" : route.prefix;
  facts.append(fact("网络类型", net.type), fact("运营商", net.isp || net.org),
    fact(origins.length ? "起源 ASN" : "数据库 ASN", origins.join(" / ") || net.reported_asn, true),
    fact("BGP 前缀", prefix, Boolean(route.announced)), fact("估计位置", location), fact("地址注册", reg));
  if (net.hostname) facts.append(fact("反向主机名", net.hostname, true));
  for (const loc of locs) {
    const label = loc.source === "ipquery" ? "IPQuery" : "proxycheck.io";
    geo.append(node("p", "geo-row", label + " · " +
      [loc.country && countryText(loc.country), loc.region, loc.city, loc.timezone].filter(Boolean).join(" / ")));
  }
  for (const entry of report.registrations) {
    geo.append(node("p", "geo-row", "RIPEstat · " +
      [entry.rir, entry.country, entry.resource, entry.registration?.slice(0, 10)].filter(Boolean).join(" / ")));
  }
  if (!geo.childElementCount) geo.append(node("p", "geo-row", "本次未取得可展示的定位或登记记录。"));
}

function renderSignals(all = false) {
  const area = $("signals");
  area.replaceChildren();
  for (const btn of document.querySelectorAll("[data-group]")) {
    btn.setAttribute("aria-pressed", String(btn.dataset.group === signalGroup));
  }
  const report = currentReport;
  if (!report?.public) {
    area.append(node("p", "fine", report ? "该地址范围不适用公网信誉检测。" : "等待查询结果…"));
    return;
  }
  for (const item of report.signals.filter((s) => all || s.group === signalGroup)) {
    const row = node("div", "signal");
    const top = node("div", "signal-line");
    const sourceNames = item.sources.map((id) => report.sources.find((s) => s.id === id)?.name).filter(Boolean);
    top.append(node("span", "signal-name", item.label));
    if (item.group === "reputation") top.append(node("span", "source-label", sourceNames.join(" / ")));
    const style = item.state === "hit" && item.group === "network" ? "info" : item.state;
    const labels = { hit: "命中", clear: "未命中", unknown: "未知", conflict: "来源分歧" };
    const source = report.sources.find((s) => s.id === item.id);
    const badge = source?.status === "not_configured" ? "未配置" : labels[item.state];
    top.append(node("span", "chip " + style, badge));
    row.append(top, node("p", "", item.detail));
    if (item.credit) row.title = item.credit + " · " + timeText(item.as_of);
    area.append(row);
  }
}

function renderSources(report) {
  const rows = $("source-rows");
  rows.replaceChildren();
  const sources = report?.sources || [];
  $("coverage-source").textContent = !report ? "等待查询" : !report.public ? "本地分类" :
    sources.filter((s) => s.status === "ok").length + " / " + sources.length + " 项返回";
  if (!sources.length) {
    rows.append(node("p", "fine", report ? "该地址在本地分类，本次没有查询第三方。" : "查询结束后可查看各数据源的状态。"));
    return;
  }
  for (const source of sources) {
    const row = node("div", "source-row");
    const top = node("div", "source-top");
    const link = node("a", "source-link", source.name + " ↗");
    link.href = source.url;
    link.target = "_blank";
    link.rel = "noreferrer";
    const label = { ok: "已返回", unavailable: "不可用", not_configured: "未配置" }[source.status] || "未知";
    top.append(link, node("span", "chip " + (source.status === "ok" ? "clear" : "unknown"), label));
    const context = [source.detail, source.checked_at && "取数 " + timeText(source.checked_at),
      source.as_of && "数据版本 " + timeText(source.as_of), source.credit].filter(Boolean);
    row.append(top, node("p", "source-meta", context.join(" · ")));
    rows.append(row);
  }
}

function receive(report, kind, exitNote) {
  currentReport = report;
  currentReport.query_mode = kind;
  diagnostics.setReport(report, kind);
  if (exitNote) currentReport.exit_observation = exitNote;
  const identity = $("identity");
  identity.textContent = report.ip;
  identity.classList.toggle("long", report.ip.length > 17);
  $("ip-family").textContent = report.family;
  const rep = report.reputation;
  $("grade").textContent = rep?.label || "不适用";
  $("grade-dot").className = "grade-dot " + (rep?.grade || "unknown");
  $("grade-note").textContent = rep ? "已核对 " + rep.checked + " / " + rep.total + " 项信誉证据 · " + rep.hits + " 项命中" : "该地址仅在本地分类";
  $("identity-note").textContent = report.public ? [report.network.type, report.network.isp || report.network.org].filter(Boolean).join(" · ") : report.scope;
  $("geo-match").textContent = report.comparison?.label || "不适用";
  $("geo-note").textContent = report.public ?
    "RIR " + (report.comparison.registered.join(" / ") || "未知") + "  ·  定位 " + (report.comparison.located.join(" / ") || "未知") : "缺少公网登记与定位的适用条件";
  $("report-meta").textContent = modeText(kind) + "  /  " + timeText(report.checked_at) + "（本地时间）";
  $("lookup-mode").textContent = kind === "example" ? "当前为公开示例" : modeText(kind);
  const anySources = report.sources.some((s) => s.status === "ok");
  let note = "";
  if (!report.public) note = report.scope + "。本次未向第三方发送该地址。";
  else if (!anySources) note = "当前来源均未返回数据，无法评估该地址。可展开下方数据源查看原因。";
  else if (report.sources.some((s) => s.status === "unavailable")) note = "部分数据源暂不可用，以下仅显示本次取得的证据。";
  showMessage("report-notice", [exitNote?.message, note].filter(Boolean).join("  "));
  setFacts(report);
  displayMap(report);
  renderSignals();
  renderSources(report);
  $("report-body").hidden = false;
  $("report-body").setAttribute("aria-busy", "false");
  setExports(true);
}

function rememberExit(ip, family) {
  const key = "ipatlas:last-exit:" + family;
  const checkedAt = new Date().toISOString();
  let previous = null;
  try {
    previous = JSON.parse(localStorage.getItem(key) || "null");
    localStorage.setItem(key, JSON.stringify({ ip, checked_at: checkedAt }));
  } catch {
    return { ip, family, checked_at: checkedAt, message: "本次出口已识别。浏览器存储不可用，无法比较历史记录。" };
  }
  let message = "首次记录此浏览器的 " + family + " 出口。下次检测可比较是否变化。";
  if (previous?.ip && previous?.checked_at) {
    message = ip === previous.ip ? "与上次 " + family + " 出口一致" : family + " 出口发生变化，上次为 " + previous.ip;
    message += "（上次观测 " + timeText(previous.checked_at) + "）。";
  }
  return { ip, family, checked_at: checkedAt, previous, message };
}

function historyRead() {
  try {
    const saved = JSON.parse(localStorage.getItem("ipatlas:live-history") || "[]");
    liveHistory = Array.isArray(saved) ? saved.filter((item) => item && typeof item.ip === "string" &&
      typeof item.checked_at === "string" && Number.isFinite(Date.parse(item.checked_at))).slice(0, 12) : [];
  } catch { liveHistory = []; }
}

function historySave() {
  try { localStorage.setItem("ipatlas:live-history", JSON.stringify(liveHistory.slice(0, 12))); } catch { /* Storage is optional. */ }
}

function renderHistory() {
  const area = $("live-history");
  area.replaceChildren();
  if (!liveHistory.length) {
    area.append(node("p", "fine", "暂无记录。每次实时检测后会在这里保留摘要。"));
    return;
  }
  for (const item of liveHistory) {
    const row = node("div", "history-row");
    const state = node("span", "history-state " + (item.level || "unknown"));
    state.title = item.label || "检测记录";
    row.append(state, node("span", "mono", item.ip || "未知"), node("span", "history-label", item.label || "—"),
      node("time", "", timeText(item.checked_at)));
    area.append(row);
  }
}

function recordHistory() {
  if (!liveReport?.egress?.ip || !liveSafety) return;
  const item = { ip: liveReport.egress.ip, checked_at: liveReport.generated_at,
    level: liveSafety.level, label: liveSafety.label };
  if (liveHistory[0]?.checked_at === item.checked_at && liveHistory[0]?.ip === item.ip) return;
  liveHistory = [item, ...liveHistory.filter((old) => old.checked_at !== item.checked_at)].slice(0, 12);
  historySave(); renderHistory();
}

function renderLive() {
  if (!liveReport || !liveSafety) return;
  const egress = liveReport.egress || {};
  const level = liveSafety.level || "unknown";
  $("monitor").className = "monitor level-" + level;
  $("overall-title").textContent = liveSafety.label;
  $("overall-summary").textContent = liveSafety.summary;
  $("overall-badge").className = "chip " + ({ pass: "clear", medium: "warn", high: "hit" }[level] || "unknown");
  $("overall-badge").textContent = liveSafety.badge || ({ pass: "基础状态良好", medium: "需要复核", high: "优先核查", unknown: "证据不足" }[level] || "待检测");
  $("overall-icon").textContent = { pass: "✓", medium: "!", high: "×", unknown: "?" }[level] || "?";
  const primaryAction = $("primary-action");
  if (liveSafety.primary_action) {
    primaryAction.textContent = liveSafety.primary_action.label + " ↓";
    primaryAction.href = liveSafety.primary_action.target;
    primaryAction.hidden = false;
  } else {
    primaryAction.hidden = true;
  }
  $("live-ip").textContent = egress.ip || "未识别";
  $("live-family").textContent = egress.ip ? (egress.ip.includes(":") ? "IPv6" : "IPv4") + " · " + (egress.source || "出口数据源") : "请检查网络后重试";
  $("live-location").textContent = [egress.country, egress.region, egress.city].filter(Boolean).join(" · ") || "未知";
  $("live-timezone").textContent = egress.timezone || "出口时区未知";
  const asn = String(egress.asn || "");
  $("live-org").textContent = [egress.org, asn && (/^AS/i.test(asn) ? asn : "AS" + asn)].filter(Boolean).join(" · ") || "未知";
  $("live-proxy").textContent = liveReport.proxy || "代理环境未知";
  $("live-updated").textContent = timeText(liveReport.generated_at);
  $("live-source").textContent = "地区名单快照 " + (liveReport.region_snapshot_date || "未知");
  const allFactors = liveSafety.factors || [];
  const attention = allFactors.filter((item) => ["high", "medium"].includes(item.severity)).length;
  const reviews = allFactors.filter((item) => item.severity === "review").length;
  const notices = allFactors.filter((item) => item.severity === "low").length;
  const missing = allFactors.filter((item) => item.severity === "unknown").length;
  $("notice-count").textContent = [attention && attention + " 项需处理", reviews && reviews + " 项官网复核", notices && notices + " 项环境提示", missing && missing + " 项数据缺失"].filter(Boolean).join(" · ") || "无新增异常";
  const factors = $("live-factors");
  factors.replaceChildren();
  if (!allFactors.length) factors.append(node("p", "fine", "本次没有新增风险信号；仍需结合账号实际使用情况判断。"));
  for (const factor of allFactors) {
    const row = node("article", "factor " + factor.severity);
    row.id = "finding-" + factor.id;
    const heading = node("div", "factor-heading");
    heading.append(node("b", "", factor.title), node("span", "factor-severity",
      { high: "优先核查", medium: "需处理", review: "官网复核", low: "环境提示", unknown: "数据缺失" }[factor.severity] || "提示"));
    const evidence = node("a", "factor-link", (factor.link_label || "查看相关证据") + " ↓");
    evidence.href = factor.target || "#guidance";
    row.append(heading, node("p", "", factor.detail), evidence);
    factors.append(row);
  }
  const advice = $("live-recommendations");
  advice.replaceChildren();
  const actions = liveSafety.actions?.length ? liveSafety.actions : (liveSafety.recommendations || []).map((detail, index) =>
    ({ id: "action-" + index, title: "处理建议 " + (index + 1), detail, target: "#platforms", link_label: "查看检测项目" }));
  actions.forEach((action, index) => {
    const item = node("li", "action-item " + (action.severity || "unknown"));
    item.id = action.id;
    const heading = node("div", "action-heading");
    heading.append(node("span", "action-number", String(index + 1)), node("h4", "", action.title));
    const evidence = node("a", "action-evidence", (action.link_label || "查看相关证据") + " →");
    evidence.href = action.target || "#platforms";
    const actionLinks = node("div", "action-links");
    actionLinks.append(evidence);
    if (action.external_url && /^https:\/\//.test(action.external_url)) {
      const official = node("a", "action-official", action.external_label || "打开官网 ↗");
      official.href = action.external_url;
      official.target = "_blank";
      official.rel = "noreferrer";
      actionLinks.append(official);
    }
    item.append(heading, node("p", "", action.detail), actionLinks);
    advice.append(item);
  });
  recordHistory();
}

function updateCountdown() {
  if (!nextRunAt || !$("auto-interval").value || $("auto-interval").value === "0") return;
  const seconds = Math.max(0, Math.ceil((nextRunAt - Date.now()) / 1000));
  const minutes = Math.floor(seconds / 60);
  $("next-refresh").textContent = activeLive ? "正在检测…" : "下次自动检测 " + String(minutes).padStart(2, "0") + ":" + String(seconds % 60).padStart(2, "0");
}

function scheduleAuto() {
  clearTimeout(autoTimer); clearInterval(countdownTimer);
  autoTimer = countdownTimer = null;
  const minutes = Number($("auto-interval").value);
  if (!minutes) { nextRunAt = 0; $("next-refresh").textContent = "自动检测已关闭"; return; }
  nextRunAt = Date.now() + minutes * 60000;
  updateCountdown();
  countdownTimer = setInterval(updateCountdown, 1000);
  autoTimer = setTimeout(() => {
    if (document.hidden) { scheduleAuto(); return; }
    runLive();
  }, minutes * 60000);
}

async function runLive() {
  if (activeLive) return;
  clearTimeout(autoTimer); clearInterval(countdownTimer);
  activeLookup?.abort();
  const controller = new AbortController();
  activeLive = controller;
  $("live-refresh").disabled = $("ai-refresh").disabled = true;
  $("live-refresh").querySelector("span").textContent = "检测中…";
  $("next-refresh").textContent = "正在检测…";
  $("live-progress").textContent = currentReport ? "正在复测，当前结果会保留到新报告返回。" : "正在识别出口并连接官方端点，通常需要 10–40 秒…";
  const slowTimer = setTimeout(() => {
    $("live-progress").textContent = "部分上游数据源响应较慢，仍在等待；已有结果会保留，本次最多等待 120 秒。";
  }, 20000);
  $("report-body").setAttribute("aria-busy", "true");
  if (!currentReport) $("report-body").hidden = true;
  try {
    const data = await resource("/api/live", { signal: controller.signal, timeout: 120000 });
    if (controller.signal.aborted) return;
    liveReport = data.live;
    liveSafety = data.safety;
    diagnostics.setLive(liveReport, liveSafety);
    let observation = null;
    if (data.ip_report?.public) {
      observation = rememberExit(data.ip_report.ip, data.ip_report.family);
      $("ip").value = data.ip_report.ip;
      receive(data.ip_report, "self", observation);
    } else {
      currentReport = null;
      diagnostics.clearTarget();
      $("report-body").hidden = true;
      setExports(false);
      showMessage("report-notice", "已取得服务检测结果，但未能建立公网 IP 档案。请查看实时状态和数据源说明。");
    }
    const exitBox = $("exit-change");
    exitBox.textContent = observation?.message || "本次未形成可比较的出口记录。";
    exitBox.className = "exit-change" + (observation?.previous && observation.previous.ip !== observation.ip ? " changed" : "");
    exitBox.hidden = false;
    renderLive();
    $("live-progress").textContent = "检测完成 · " + timeText(liveReport.generated_at) + " · 处理指引已按优先级列在下方";
  } catch (error) {
    if (controller.signal.aborted) return;
    const message = error.name === "AbortError" ? "检测超时，请稍后重试。" : error.message;
    $("live-progress").textContent = "本次检测未完成 · " + message;
    if (!liveReport) {
      $("overall-title").textContent = "暂时无法完成检测";
      $("overall-summary").textContent = "请确认本地服务正在运行且网络可用。已有结果不会因失败而被清除。";
    }
  } finally {
    clearTimeout(slowTimer);
    if (activeLive === controller) activeLive = null;
    $("live-refresh").disabled = $("ai-refresh").disabled = false;
    $("live-refresh").querySelector("span").textContent = "立即检测";
    $("report-body").setAttribute("aria-busy", "false");
    scheduleAuto();
  }
}

function lookupStart(kind) {
  activeLive?.abort();
  activeLookup?.abort();
  const controller = new AbortController();
  activeLookup = controller;
  currentReport = null;
  diagnostics.clearTarget();
  signalGroup = "reputation";
  setExports(false);
  showMessage("lookup-message", "");
  showMessage("report-notice", "");
  $("report-body").setAttribute("aria-busy", "true");
  $("report-body").hidden = true;
  $("report-meta").textContent = kind === "self" ? "正在识别当前浏览器的公网出口…" : "正在查询 " + $("ip").value.trim() + "…";
  renderSources(null);
  displayMap(null);
  return controller;
}

async function lookup(kind = "manual") {
  const controller = lookupStart(kind);
  const ip = $("ip").value.trim();
  try {
    const report = await resource("/api/report?ip=" + encodeURIComponent(ip), { signal: controller.signal, timeout: 30000 });
    if (controller.signal.aborted) return;
    receive(report, kind);
  } catch (error) {
    if (controller.signal.aborted) return;
    let message = error.name === "AbortError" ? "查询超时，请重试。" : error.message;
    if (error instanceof TypeError) message = "无法连接检测服务，请确认服务已启动后重试。";
    showMessage("lookup-message", message);
    $("report-body").setAttribute("aria-busy", "false");
    $("report-meta").textContent = "本次检测未完成";
    showMessage("report-notice", message);
    $("map-caption").textContent = "暂无定位数据";
  } finally {
    if (activeLookup === controller) activeLookup = null;
  }
}

const probeTargets = {
  site: { label: "当前检测站", url: "/api/ping", status: 204 },
  cloudflare: { label: "Cloudflare 测速节点", url: "https://speed.cloudflare.com/__down?bytes=0", status: 200 }
};

function probePath() {
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  const sameSite = $("destination").value === "site";
  $("probe-path").textContent = sameSite ? "浏览器 → " + location.host + (local ? "（本机回环，仅测本机服务）" : "（本站 HTTP 往返）") :
    "浏览器 → speed.cloudflare.com（公网 HTTP 往返）";
}

function unfilledBars() {
  $("plot").replaceChildren(...Array.from({ length: 8 }, () => node("i", "plot-bar")));
}

function clearMeasurement() {
  activeProbe?.abort();
  activeProbe = null;
  measurement = null;
  $("connection").classList.remove("has-measurement");
  $("latency").textContent = $("jitter").textContent = $("success").textContent = "—";
  $("probe").querySelector("span").textContent = "开始测量";
  $("probe-status").textContent = "等待测量";
  unfilledBars();
  probePath();
}

function stats(samples) {
  const sorted = samples.filter((n) => n !== null).sort((a,b) => a-b);
  const mid = Math.floor(sorted.length / 2);
  const median = !sorted.length ? null : sorted.length % 2 ? sorted[mid] : (sorted[mid-1] + sorted[mid]) / 2;
  const deltas = [];
  for (let i = 1; i < samples.length; i++) {
    if (samples[i] !== null && samples[i-1] !== null) deltas.push(Math.abs(samples[i] - samples[i-1]));
  }
  const jitter = deltas.length ? deltas.reduce((a,b) => a+b, 0) / deltas.length : null;
  return { median_ms: median, mean_adjacent_delta_ms: jitter, successful: sorted.length };
}

function showMeasurements(samples) {
  const raw = stats(samples);
  $("latency").textContent = raw.median_ms?.toFixed(1) ?? "—";
  $("jitter").textContent = raw.mean_adjacent_delta_ms?.toFixed(1) ?? "—";
  $("success").textContent = raw.successful;
  const peak = Math.max(1, ...samples.filter((s) => s !== null));
  const bars = $("plot").children;
  samples.forEach((s, i) => {
    bars[i].className = "plot-bar " + (s === null ? "failed" : "measured");
    bars[i].style.height = (s === null ? 4 : 5 + s / peak * 23) + "px";
    bars[i].title = "第 " + (i+1) + " 次 · " + (s === null ? "失败" : s.toFixed(1) + " ms");
  });
  return raw;
}

async function runProbe() {
  if (activeProbe) {
    clearMeasurement();
    $("probe-status").textContent = "测量已取消";
    return;
  }
  clearMeasurement();
  const controller = new AbortController();
  activeProbe = controller;
  const key = $("destination").value;
  const target = probeTargets[key];
  const samples = [];
  $("probe").querySelector("span").textContent = "取消测量";
  for (let i = 0; i < 8; i++) {
    if (controller.signal.aborted) return;
    $("probe-status").textContent = "正在采样 " + (i + 1) + " / 8…";
    const url = new URL(target.url, location.origin);
    url.searchParams.set("sample", Date.now() + "-" + i);
    const start = performance.now();
    try {
      await resource(url.href, { signal: controller.signal, binary: true, expected: target.status, timeout: 3000 });
      samples.push(Math.round((performance.now() - start) * 10) / 10);
    } catch {
      if (controller.signal.aborted) return;
      samples.push(null);
    }
    if (controller.signal.aborted) return;
    showMeasurements(samples);
    if (i < 7) await new Promise((resolve) => setTimeout(resolve, 160));
  }
  if (controller.signal.aborted) return;
  const result = stats(samples);
  measurement = { target: new URL(target.url, location.origin).href, target_label: target.label,
    vantage: "browser_http_round_trip", checked_at: new Date().toISOString(), samples_ms: samples, ...result };
  $("connection").classList.add("has-measurement");
  const values = samples.map((n) => n === null ? "失败" : n.toFixed(1)).join(" / ");
  $("probe-status").textContent = result.successful ? "8 次采样（ms）  " + values : "8 次 HTTP 请求均失败。可切换目的地后重试。";
  $("probe").querySelector("span").textContent = "重新测量";
  activeProbe = null;
}

function exportJson() {
  if (!currentReport) return;
  const exported = { ...currentReport, live_check: liveReport, safety_assessment: liveSafety,
    connection_measurement: measurement, ...diagnostics.snapshot() };
  const url = URL.createObjectURL(new Blob([JSON.stringify(exported, null, 2)], { type: "application/json" }));
  const link = node("a");
  link.href = url;
  link.download = "IPAtlas-" + currentReport.ip.replaceAll(":", "_") + "-" + currentReport.checked_at.replace(/[:.]/g, "-") + ".json";
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  $("export").open = false;
}

function preparePrint() {
  if (!currentReport || priorPrintState) return;
  priorPrintState = [$("sources").open, $("geo-detail").open];
  $("sources").open = $("geo-detail").open = true;
  renderSignals(true);
  diagnostics.printOpen(true);
}

$("lookup-form").addEventListener("submit", (evt) => { evt.preventDefault(); lookup("manual"); });
$("my-ip").addEventListener("click", runLive);
$("live-refresh").addEventListener("click", runLive);
$("auto-interval").addEventListener("change", () => {
  try { localStorage.setItem("ipatlas:auto-minutes", $("auto-interval").value); } catch { /* Optional preference. */ }
  scheduleAuto();
});
$("clear-history").addEventListener("click", () => {
  liveHistory = [];
  try { localStorage.removeItem("ipatlas:live-history"); } catch { /* Optional storage. */ }
  renderHistory();
});
document.addEventListener("visibilitychange", () => { if (!document.hidden && nextRunAt && Date.now() >= nextRunAt) runLive(); });
$("probe").addEventListener("click", runProbe);
$("destination").addEventListener("change", clearMeasurement);
$("download").addEventListener("click", exportJson);
$("print").addEventListener("click", () => { $("export").open = false; preparePrint(); window.print(); });
window.addEventListener("beforeprint", preparePrint);
window.addEventListener("afterprint", () => {
  if (!priorPrintState) return;
  [$("sources").open, $("geo-detail").open] = priorPrintState;
  priorPrintState = null; renderSignals(); diagnostics.printOpen(false);
});
for (const button of document.querySelectorAll("[data-group]")) {
  button.addEventListener("click", () => { signalGroup = button.dataset.group; renderSignals(); });
}
document.querySelector(".inside-link").addEventListener("click", () => { $("sources").open = true; });
function paintNav(section) {
  document.querySelectorAll(".mast nav a").forEach((a) => {
    const selected = a.hash === section;
    a.classList.toggle("nav-current", selected);
    if (selected) a.setAttribute("aria-current", "location"); else a.removeAttribute("aria-current");
  });
}
function syncNav() {
  const mastHeight = document.querySelector(".mast").offsetHeight;
  const rootPadding = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
  let section = "#monitor";
  for (const link of document.querySelectorAll(".mast nav a")) {
    const target = document.querySelector(link.hash);
    if (!target) continue;
    // Anchor scrolling accounts for both scroll padding and target scroll margin.
    // Include both so the active tab follows the visible section after the jump.
    const targetMargin = parseFloat(getComputedStyle(target).scrollMarginTop) || 0;
    const threshold = Math.max(mastHeight + 28, rootPadding + targetMargin + 8);
    if (target.getBoundingClientRect().top <= threshold) section = link.hash;
  }
  paintNav(section);
}
let navFrame = null;
function queueNavSync() {
  if (navFrame) return;
  navFrame = requestAnimationFrame(() => { navFrame = null; syncNav(); });
}
window.addEventListener("hashchange", queueNavSync);
window.addEventListener("scroll", queueNavSync, { passive: true });
window.addEventListener("resize", queueNavSync);
document.addEventListener("click", (evt) => { if (!$("export").contains(evt.target)) $("export").open = false; });
document.addEventListener("keydown", (evt) => { if (evt.key === "Escape" && $("export").open) { $("export").open = false; $("export").querySelector("summary").focus(); } });
syncNav();
clearMeasurement();
historyRead(); renderHistory();
try {
  const savedInterval = localStorage.getItem("ipatlas:auto-minutes");
  if (["0", "1", "5", "15", "30"].includes(savedInterval)) $("auto-interval").value = savedInterval;
} catch { /* Use the five-minute default. */ }
diagnostics.init();
resource("/api/health").then((health) => {
  diagnostics.localConsole(health.local_console);
  $("service").className = "service online"; $("service").querySelector("span").textContent = "本机服务在线";
}).catch(() => {
  $("service").className = "service offline"; $("service").querySelector("span").textContent = "服务不可用";
}).finally(runLive);
