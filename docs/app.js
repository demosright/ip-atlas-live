"use strict";

const $ = (id) => document.getElementById(id);
const SERVICES = [
  { id: "openai", name: "ChatGPT", web: "https://chatgpt.com/", trace: "https://chatgpt.com/cdn-cgi/trace", api: "https://api.openai.com/v1/models", expected: [401], statusApi: "https://status.openai.com/api/v2/status.json", status: "https://status.openai.com/", regionSource: "https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories" },
  { id: "claude", name: "Claude", web: "https://claude.ai/", trace: "https://claude.ai/cdn-cgi/trace", api: "https://api.anthropic.com/v1/models", expected: [401], statusApi: "https://status.anthropic.com/api/v2/status.json", status: "https://status.anthropic.com/", regionSource: "https://www.anthropic.com/legal/supported-regions" },
  { id: "gemini", name: "Gemini", web: "https://aistudio.google.com/", trace: null, api: "https://generativelanguage.googleapis.com/v1beta/models", expected: [400, 403], statusApi: null, status: "https://aistudio.google.com/status", regionSource: "https://ai.google.dev/gemini-api/docs/available-regions" },
  { id: "grok", name: "Grok", web: "https://grok.com/", trace: "https://grok.com/cdn-cgi/trace", api: "https://api.x.ai/v1/models", expected: [401], statusApi: null, status: "https://status.x.ai/", regionSource: "https://help.x.com/en/using-x/about-grok" }
];
let policy = null;
let currentReport = null;
let running = false;
let autoTimer = null;
let countdownTimer = null;
let nextRunAt = 0;
let history = [];
const manualResults = {};

function node(tag, cls, value) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (value !== null && value !== undefined) el.textContent = value;
  return el;
}
function link(label, href, cls = "source-link") {
  const a = node("a", cls, label); a.href = href; a.target = "_blank"; a.rel = "noreferrer"; return a;
}
function timeText(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString("zh-CN", { hour12: false }) : "—";
}
function validIP(value) {
  if (typeof value !== "string" || value.length > 45) return false;
  if (/^[0-9a-fA-F:]+$/.test(value) && value.includes(":")) return true;
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}
async function request(url, { timeout = 12000, mode = "cors" } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const sameOrigin = new URL(url, location.href).origin === location.origin;
    // Some CORS providers reject the extra cache request headers emitted by no-store.
    // Keep no-store for our static JSON, but use a simple standard request upstream.
    return await fetch(url, { mode, credentials: "omit", signal: controller.signal,
      ...(sameOrigin ? { cache: "no-store", referrerPolicy: "no-referrer" } : {}) });
  } finally { clearTimeout(timer); }
}
async function json(url, timeout = 12000) {
  const response = await request(url, { timeout });
  if (!response.ok) throw new Error("HTTP " + response.status);
  return await response.json();
}
async function optional(loader, label) {
  try { return { status: "ok", data: await loader(), label }; }
  catch (error) { return { status: "unavailable", data: null, label, detail: error.name === "AbortError" ? "请求超时" : "浏览器未取得可读响应" }; }
}
function countryKey(value) {
  const compact = (value || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "");
  return policy.aliases[compact] || compact;
}
function asnText(value) {
  if (!value) return "";
  const text = String(value); return /^AS/i.test(text) ? text : "AS" + text;
}

async function getEgress() {
  try {
    const data = await json("https://ipwho.is/");
    if (data.success !== false && validIP(data.ip)) return normalizeEgress(data, "ipwho.is");
  } catch { /* Try the independent fallback. */ }
  const data = await json("https://ipapi.co/json/");
  if (!validIP(data.ip) || data.error) throw new Error("出口识别失败");
  return normalizeEgress(data, "ipapi.co");
}
function normalizeEgress(data, source) {
  const connection = data.connection || {};
  const timezone = data.timezone || {};
  return { ip: data.ip, country: data.country_name || data.country || "", country_code: (data.country_code || "").toUpperCase(),
    region: data.region || "", city: data.city || "", org: connection.org || connection.isp || data.org || "",
    asn: connection.asn || data.asn || "", timezone: timezone.id || data.timezone || "",
    timezone_offset: timezone.offset ?? data.utc_offset ?? null, source };
}
async function ipQuery(ip) {
  const data = await json("https://api.ipquery.io/" + encodeURIComponent(ip));
  if (data.ip !== ip) throw new Error("IP 不匹配");
  return data;
}
async function traceProbe(spec) {
  if (!spec.trace) return { status: "unknown", label: "无同类 Trace", message: "Gemini 没有同类 Cloudflare Trace，按通用出口评估。" };
  try {
    const response = await request(spec.trace);
    if (!response.ok) return { status: "unknown", label: "Trace 未确认", message: "服务返回 HTTP " + response.status + "，不据此判断浏览器或账号。" };
    const entries = Object.fromEntries((await response.text()).split(/\r?\n/).filter((line) => line.includes("=")).map((line) => line.split(/=(.*)/s)));
    if (!validIP(entries.ip)) throw new Error("invalid trace");
    return { status: "pass", ip: entries.ip, loc: (entries.loc || "").toUpperCase(), colo: entries.colo || "", warp: entries.warp || "",
      label: "已读取服务出口", message: entries.ip + " · " + (entries.loc || "地区未知") + " · 节点 " + (entries.colo || "未知") };
  } catch { return { status: "unknown", label: "Trace 未确认", message: "浏览器未读取到 Trace；可能是网络或跨域限制，不代表服务不可用。" }; }
}
async function webProbe(spec) {
  const started = performance.now();
  try {
    const response = await request(spec.web, { mode: "no-cors", timeout: 9000 });
    if (response.type !== "opaque") throw new Error("unexpected response");
    return { status: "info", label: "收到跨站响应", message: "浏览器未开放 HTTP 状态或页面内容；请以正常打开官网的结果为准。", ms: Math.round(performance.now() - started) };
  } catch { return { status: "unknown", label: "连通未确认", message: "未收到跨站响应；可能受网络、超时或浏览器策略影响。请直接打开官网复核。" }; }
}
function apiMessage(body) {
  try { const data = JSON.parse(body); return String(data.error?.message || data.error || data.message || "").slice(0, 240); }
  catch { return ""; }
}
async function apiProbe(spec) {
  const started = performance.now();
  try {
    const response = await request(spec.api);
    const body = await response.text();
    const message = apiMessage(body);
    const lower = (body + " " + message).toLowerCase();
    const ms = Math.round(performance.now() - started);
    if (/unsupported_country|unsupported country|not available in your (country|region)|region_not_supported/.test(lower))
      return { status: "fail", reason: "region", label: "API 返回地区限制", message: message || "官方响应包含地区限制标记", http: response.status, ms };
    if (response.status === 429) return { status: "warn", label: "API 限流", message: "HTTP 429；稍后恢复正常请求，不等于封禁。", http: 429, ms };
    if (response.status >= 500) return { status: "warn", label: "API 服务异常", message: "官方端点或沿途网关返回 HTTP " + response.status, http: response.status, ms };
    if (response.ok || spec.expected.includes(response.status)) return { status: "pass", reason: "auth_required", label: response.ok ? "API 响应 " + response.status : "API 可达 · 需鉴权",
      message: "匿名响应 HTTP " + response.status + "；未验证账号、Key、配额或对话能力。", http: response.status, ms };
    return { status: "unknown", label: "API 待复核", message: "HTTP " + response.status + (message ? " · " + message : ""), http: response.status, ms };
  } catch {
    try {
      const response = await request(spec.api, { mode: "no-cors", timeout: 8000 });
      if (response.type === "opaque") return { status: "info", label: "收到 API 跨站响应", message: "该平台未向公共页面开放可读状态；不透明响应不能当作 HTTP 200 或 401。" };
    } catch { /* Report an unconfirmed probe, not a ban. */ }
    return { status: "unknown", label: "API 未确认", message: "浏览器未取得可读响应；可能受 CORS、网络或浏览器策略影响。" };
  }
}
async function statusProbe(spec) {
  if (!spec.statusApi) return { status: "unknown", label: "查看官方状态", message: "公共版未适配该平台的结构化状态接口，请打开官方状态页。" };
  try {
    const data = await json(spec.statusApi);
    const indicator = data.status?.indicator || "unknown";
    const description = data.status?.description || indicator;
    if (indicator === "none") return { status: "pass", label: "官方状态正常", message: description };
    if (["major", "critical"].includes(indicator)) return { status: "warn", label: "官方报告故障", message: description };
    return { status: "warn", label: "官方状态提示", message: description };
  } catch { return { status: "unknown", label: "官方状态未读取", message: "请打开官方状态页复核。" }; }
}
function regionProbe(spec, trace, egress) {
  if (spec.id === "grok") return { status: "review", label: "按 X 官方范围复核",
    message: "出口参考地区 " + (trace.loc || egress.country || "未知") + "。Grok 官方说明其可用国家随 X 的可用范围变化，请通过官方说明和 grok.com 实测复核。" };
  const code = trace.loc || egress.country_code;
  if (spec.id === "openai" || spec.id === "claude") {
    if (!code) return { status: "review", label: "地区待复核", message: "缺少可核对的国家代码。" };
    if (code === "UA") return { status: "review", label: "部分地区需核对", message: "乌克兰部分地区开放，请查看官方条件。" };
    const supported = new Set((policy.codes[spec.id] || "").split(/\s+/));
    if (supported.has(code)) return { status: "pass", label: "官方名单已列出", message: "服务出口 " + code + " 在地区快照 " + policy.verified + " 中；不代表账号资格。" };
    return { status: "fail", label: "官方名单未列出", message: "服务出口 " + code + " 未在地区快照 " + policy.verified + " 中单列，请打开官方名单复核。" };
  }
  const name = trace.ip && trace.ip !== egress.ip ? "" : egress.country;
  if (!name) return { status: "review", label: "地区待复核", message: "缺少可匹配的国家名称。" };
  const supported = new Set((policy.snapshot.providers.gemini?.supported || []).map(countryKey));
  return supported.has(countryKey(name)) ? { status: "pass", label: "官方名单已列出", message: name + " 在地区快照 " + policy.verified + " 中。" } :
    { status: "fail", label: "官方名单未列出", message: name + " 未在 Gemini 地区快照中单列，请打开官方名单复核。" };
}
function timezoneProbe(egress) {
  const value = egress.timezone_offset;
  if (value === null || value === undefined) return { status: "unknown", label: "时区未知", message: "未获得出口时区偏移。" };
  const seconds = typeof value === "number" ? value : ((match) => match ? (Number(match[2]) * 3600 + Number(match[3]) * 60) * (match[1] === "+" ? 1 : -1) : null)(String(value).match(/^([+-])(\d{2}):?(\d{2})$/));
  if (seconds === null) return { status: "unknown", label: "时区未知", message: "出口时区格式未识别。" };
  const local = -new Date().getTimezoneOffset() * 60;
  return { status: local === seconds ? "pass" : "review", label: local === seconds ? "时区偏移一致" : "时区环境不同",
    message: local === seconds ? "本机与出口 UTC 偏移一致；不代表风控结论。" : "本机与出口 UTC 偏移不同；只是环境提示，确认系统自动同步时间即可，不建议伪造时区。" };
}
async function collectService(spec, egress) {
  const [trace, web, api, official] = await Promise.all([traceProbe(spec), webProbe(spec), apiProbe(spec), statusProbe(spec)]);
  return { ...spec, webUrl: spec.web, apiUrl: spec.api, trace, web, api, official, region: regionProbe(spec, trace, egress), timezone: timezoneProbe(egress) };
}

function assessPublic(report) {
  const factors = [];
  const add = (severity, id, title, detail, action, target, external = null) => factors.push({ severity, id, title, detail, action, target, external });
  const risk = report.ipquery?.data?.risk || {};
  for (const [key, title] of [["is_proxy", "公开代理"], ["is_vpn", "VPN 出口"], ["is_tor", "Tor 出口"]]) {
    if (risk[key] === true) add("medium", "network-" + key, "检测到" + title,
      "IPQuery 报告了该网络属性；属性本身不是封禁证据。",
      "确认这是不是你主动使用的网络，核对 AI 域名的分流节点，并在使用期间保持出口稳定，避免频繁切换。", "#ip-details");
  }
  if (risk.is_datacenter === true) add("low", "network-hosting", "检测到机房 / 托管属性",
    "IPQuery 将当前出口标记为机房或托管网络；这不等于存在滥用记录。",
    "如果你正在使用 VPS，这是预期属性，不需要仅因此更换 IP。以各平台官网实测为准。", "#ip-details");
  const timezoneReviews = [];
  for (const service of report.services) {
    if (service.region.status === "fail" || service.api.reason === "region") add("high", "region-" + service.id, service.name + " · 出口地区可能不受支持",
      service.region.message + (service.api.reason === "region" ? " " + service.api.message : ""),
      "打开官方地区说明复核服务出口。若定位有误，先核对 Trace 与 GeoIP；若实际资格不符合条款，不要尝试绕过限制。", "#service-" + service.id, service.regionSource);
    if (service.trace.status === "pass" && service.trace.ip !== report.egress.ip) add("medium", "route-" + service.id, service.name + " · 服务出口与通用出口不同",
      "通用出口 " + report.egress.ip + "；" + service.name + " Trace 出口 " + service.trace.ip + "。",
      "核对代理或分流规则中该服务使用的节点。通用 IP 的网络属性不能直接套用到不同的服务出口。", "#service-" + service.id, service.webUrl);
    if (service.region.status === "review") add("review", "review-" + service.id, service.name + " · 地区或资格需官网复核",
      service.region.message, "打开官方说明并用正常浏览器访问官网；能正常使用时记录实测结果，不要仅凭 GeoIP 下结论。", "#service-" + service.id, service.regionSource);
    if (service.web.status === "unknown") add("review", "web-" + service.id, service.name + " · 官网浏览器连通未确认",
      service.web.message, "直接打开官网。能正常打开即可记录“网页可正常打开”；如果连正常浏览器也失败，再保存完整错误并查看官方状态。", "#service-" + service.id, service.webUrl);
    if (service.api.status === "warn") add("low", "api-" + service.id, service.name + " · " + service.api.label,
      service.api.message, "先查看官方状态和配额说明，避免频繁重试。服务端故障或限流不等于 IP 被封。", "#service-" + service.id, service.status);
    if (service.timezone.status === "review") timezoneReviews.push(service);
  }
  if (timezoneReviews.length) add("low", "timezone-environment", "本机与出口时区不同" + (timezoneReviews.length > 1 ? "（" + timezoneReviews.length + " 个服务提示）" : ""),
    timezoneReviews.map((service) => service.name).join("、") + "：" + timezoneReviews[0].timezone.message,
    "确认本机自动同步日期和时间即可。时区偏移不同本身不是封禁证据，不需要仅因此更换 IP。", "#service-" + timezoneReviews[0].id);
  const rank = { high: 0, medium: 1, review: 2, low: 3 };
  factors.sort((a, b) => rank[a.severity] - rank[b.severity]);
  const high = factors.filter((f) => f.severity === "high").length;
  const medium = factors.filter((f) => f.severity === "medium").length;
  const reviews = factors.filter((f) => f.severity === "review").length;
  const low = factors.filter((f) => f.severity === "low").length;
  let level, label, badge, summary;
  if (high) { level = "high"; label = factors[0].title; badge = high + " 项优先核查"; summary = factors[0].action; }
  else if (medium) { level = "medium"; label = factors[0].title; badge = medium + " 项需处理"; summary = factors[0].action; }
  else {
    level = "pass"; label = "出口识别完成 · " + (report.egress.country || report.egress.country_code || "位置未知");
    badge = [reviews + " 项官网复核", low && low + " 项环境提示"].filter(Boolean).join(" · ");
    summary = "你的公网出口已由当前浏览器直接识别。ChatGPT、Claude、Grok 的 Trace 为服务级观测；匿名 API 和跨站响应不代表账号已验证。";
  }
  const actions = factors.map((f) => ({ id: "action-" + f.id, title: f.title, severity: f.severity, detail: f.action, target: f.target, external: f.external }));
  if (!actions.length) actions.push({ id: "action-routine", title: "保持稳定、合规地使用", severity: "pass",
    detail: "无需修复。避免频繁切换出口，并打开需要使用的平台官网进行一次正常登录和对话测试。", target: "#platforms" });
  return { level, label, badge, summary, factors, actions,
    primary: factors.length ? { label: "查看处理步骤：" + factors[0].title, target: "#action-" + factors[0].id } : null };
}

function chipClass(status) { return { pass: "clear", fail: "hit", warn: "warn", review: "info", info: "info" }[status] || "unknown"; }
function aiRow(label, status, title, evidence) {
  const row = node("div", "ai-row"); const head = node("div", "ai-line");
  head.append(node("b", "", label), node("span", "chip " + chipClass(status), title)); row.append(head);
  if (evidence) row.append(node("p", "", evidence)); return row;
}
function renderCards(report) {
  const area = $("ai-cards"); area.replaceChildren();
  for (const service of report.services) {
    const manual = manualResults[service.id];
    const manualPositive = manual && Date.parse(manual.checked_at) >= Date.parse(report.generated_at) && ["page", "chat", "login"].includes(manual.state);
    const state = service.region.status === "fail" ? "fail" : service.trace.ip && service.trace.ip !== report.egress.ip ? "warn" : service.region.status === "review" ? "warn" : "pass";
    const card = node("article", "ai-card live-ai-card " + state); card.id = "service-" + service.id; card.tabIndex = -1;
    const head = node("div", "ai-heading"); const title = node("div", "ai-title-group");
    title.append(node("h3", "", service.name), node("span", "service-domain", new URL(service.webUrl).hostname));
    head.append(title, node("span", "chip " + chipClass(manualPositive ? "pass" : state), manualPositive ? (manual.state === "chat" ? "本人确认可对话" : "本人确认网页可用") : state === "pass" ? "基础检测完成" : state === "fail" ? "地区需优先核查" : "需官网复核"));
    card.append(head);
    const links = node("div", "ai-links"); links.append(link("打开官网 ↗", service.webUrl), link(service.id === "grok" ? "官方可用范围 ↗" : "地区名单 ↗", service.regionSource), link("官方状态 ↗", service.status)); card.append(links);
    if (manualPositive) card.append(node("p", "service-summary", "已由你记录为“" + manual.label + "”；原始技术证据保留。"));
    card.append(aiRow("服务出口地区", service.region.status, service.region.label, service.region.message));
    const same = service.trace.ip && service.trace.ip === report.egress.ip;
    card.append(aiRow("服务专属 Trace", service.trace.status, same ? "与通用出口一致" : service.trace.label,
      service.trace.message + (same ? "；IP 一致" : service.trace.ip ? "；与通用 IP 不同，请核对分流" : "")));
    card.append(aiRow("官网 · 本浏览器", service.web.status, service.web.label, service.web.message));
    card.append(aiRow("模型 API · 匿名", service.api.status, service.api.label, service.api.message));
    card.append(aiRow("时区环境", service.timezone.status, service.timezone.label, service.timezone.message));
    card.append(aiRow("官方故障状态", service.official.status, service.official.label, service.official.message));
    const label = node("label", "manual-outcome", "我的正常浏览器实测"); const select = node("select");
    for (const [value, caption] of [["", "尚未验证"], ["page", "网页可正常打开"], ["chat", "已成功对话"], ["login", "仅进入登录页"], ["challenge", "出现验证页"], ["region", "官网提示地区受限"], ["other", "其他访问错误"]]) {
      const option = node("option", "", caption); option.value = value; select.append(option);
    }
    select.value = manualResults[service.id]?.state || "";
    select.addEventListener("change", () => {
      if (select.value) manualResults[service.id] = { state: select.value, label: select.selectedOptions[0].textContent, checked_at: new Date().toISOString() };
      else delete manualResults[service.id];
      renderCards(currentReport);
    });
    label.append(select); card.append(label);
    if (manual) card.append(node("p", "hop-note", manual.label + " · " + timeText(manual.checked_at)));
    area.append(card);
  }
}
function fact(label, value, mono = false) {
  const row = node("div"); row.append(node("dt", "", label), node("dd", mono ? "mono" : "", value || "未知")); return row;
}
function renderIdentity(report) {
  const { egress, ipquery, route, rir } = report;
  $("live-ip").textContent = egress.ip; $("identity").textContent = egress.ip;
  $("identity").classList.toggle("long", egress.ip.length > 17);
  $("live-family").textContent = (egress.ip.includes(":") ? "IPv6" : "IPv4") + " · " + egress.source; $("ip-family").textContent = egress.ip.includes(":") ? "IPv6" : "IPv4";
  $("live-location").textContent = [egress.country, egress.region, egress.city].filter(Boolean).join(" · ") || "未知";
  $("live-timezone").textContent = egress.timezone || "出口时区未知";
  $("live-org").textContent = [egress.org || ipquery.data?.isp?.isp, asnText(route.data?.asns?.[0]?.asn || ipquery.data?.isp?.asn || egress.asn)].filter(Boolean).join(" · ") || "未知";
  const risk = ipquery.data?.risk || {};
  $("live-network").textContent = risk.is_datacenter ? "机房 / 托管标记 · 非封禁结论" : "IPQuery 网络属性已核对";
  $("identity-note").textContent = [ipquery.data?.isp?.isp || egress.org, ipquery.data?.isp?.org].filter(Boolean).join(" · ") || "网络归属已识别";
  $("network-grade").textContent = risk.is_tor ? "Tor 出口" : risk.is_proxy ? "公开代理" : risk.is_vpn ? "VPN 出口" : risk.is_datacenter ? "机房 / 托管" : ipquery.status === "ok" ? "未命中所查属性" : "属性待确认";
  $("network-note").textContent = ipquery.status === "ok" ? "仅表示 IPQuery 本次标记；不代表完整信誉或平台内部评分" : "IPQuery 暂不可用";
  const origins = (route.data?.asns || []).map((item) => asnText(item.asn)).join(" / ");
  const registrations = rir.data?.rirs || [];
  const latest = registrations.reduce((best, row) => !best || Number(String(row.resource).split("/")[1]) > Number(String(best.resource).split("/")[1]) ? row : best, null);
  const registered = latest?.country || "";
  $("geo-match").textContent = route.status !== "ok" ? "BGP 待确认" : registered && registered === egress.country_code ? "登记与定位一致" : registered ? "登记与定位不同" : "登记国家未知";
  $("geo-note").textContent = "BGP " + (route.data?.resource || "未知") + " · RIR " + (registered || "未知") + " · GeoIP " + (egress.country_code || "未知");
  const facts = $("network-facts"); facts.replaceChildren(
    fact("公网 IP", egress.ip, true), fact("网络类型", $("network-grade").textContent), fact("运营商", ipquery.data?.isp?.isp || egress.org),
    fact("起源 ASN", origins || asnText(egress.asn), true), fact("BGP 前缀", route.data?.resource, true), fact("估计位置", [egress.country, egress.region, egress.city].filter(Boolean).join(" · ")),
    fact("RIR 登记", [latest?.rir, registered, latest?.resource].filter(Boolean).join(" · ")), fact("数据来源", egress.source + " / IPQuery / RIPEstat"));
  const sources = [ipquery, route, rir, { status: "ok", label: egress.source, detail: "当前浏览器出口" }];
  const sourceArea = $("source-rows"); sourceArea.replaceChildren();
  for (const source of sources) {
    const row = node("div", "source-row"); const top = node("div", "source-top"); top.append(node("b", "", source.label), node("span", "chip " + (source.status === "ok" ? "clear" : "unknown"), source.status === "ok" ? "已返回" : "不可用"));
    row.append(top, node("p", "source-meta", source.detail || "直接由当前浏览器查询")); sourceArea.append(row);
  }
  $("report-meta").textContent = "当前浏览器出口 · " + timeText(report.generated_at);
}
function renderGuidance(safety) {
  $("notice-count").textContent = [safety.factors.filter((f) => ["high", "medium"].includes(f.severity)).length + " 项需处理",
    safety.factors.filter((f) => f.severity === "review").length + " 项官网复核", safety.factors.filter((f) => f.severity === "low").length + " 项环境提示"].filter((s) => !s.startsWith("0 ")).join(" · ") || "无新增异常";
  const findings = $("live-factors"); findings.replaceChildren();
  if (!safety.factors.length) findings.append(node("p", "fine", "本次没有新增异常信号；仍请结合官网实际使用情况。"));
  for (const factor of safety.factors) {
    const row = node("article", "factor " + factor.severity); const head = node("div", "factor-heading");
    head.append(node("b", "", factor.title), node("span", "factor-severity", { high: "优先核查", medium: "需处理", review: "官网复核", low: "环境提示" }[factor.severity]));
    const evidence = node("a", "factor-link", "查看相关证据 ↓"); evidence.href = factor.target;
    row.append(head, node("p", "", factor.detail), evidence); findings.append(row);
  }
  const list = $("live-recommendations"); list.replaceChildren();
  safety.actions.forEach((action, index) => {
    const item = node("li", "action-item " + action.severity); item.id = action.id;
    const head = node("div", "action-heading"); head.append(node("span", "action-number", String(index + 1)), node("h4", "", action.title));
    const links = node("div", "action-links"); const evidence = node("a", "action-evidence", "查看相关证据 →"); evidence.href = action.target; links.append(evidence);
    if (action.external) links.append(link("打开官方页面 ↗", action.external, "action-official"));
    item.append(head, node("p", "", action.detail), links); list.append(item);
  });
}
function renderHistory() {
  const area = $("live-history"); area.replaceChildren();
  if (!history.length) { area.append(node("p", "fine", "暂无记录。每次检测后保留摘要。")); return; }
  for (const item of history) {
    const row = node("div", "history-row"); row.append(node("span", "history-state " + item.level), node("span", "mono", item.ip), node("span", "history-label", item.label), node("time", "", timeText(item.checked_at))); area.append(row);
  }
}
function saveHistory(report, safety) {
  const item = { ip: report.egress.ip, checked_at: report.generated_at, level: safety.level, label: safety.label };
  history = [item, ...history.filter((old) => old.checked_at !== item.checked_at)].slice(0, 12);
  try { localStorage.setItem("ipatlas:public-history", JSON.stringify(history)); } catch { /* Optional. */ }
  renderHistory();
}
function rememberExit(report) {
  const family = report.egress.ip.includes(":") ? "IPv6" : "IPv4"; const key = "ipatlas:public-exit:" + family;
  let previous = null;
  try { previous = JSON.parse(localStorage.getItem(key) || "null"); localStorage.setItem(key, JSON.stringify({ ip: report.egress.ip, checked_at: report.generated_at })); }
  catch { return "出口已识别；浏览器存储不可用，无法比较历史。"; }
  const message = previous?.ip ? (previous.ip === report.egress.ip ? "与上次 " + family + " 出口一致" : family + " 出口发生变化，上次为 " + previous.ip) : "首次记录此浏览器的 " + family + " 出口";
  $("exit-change").className = "exit-change" + (previous?.ip && previous.ip !== report.egress.ip ? " changed" : "");
  return message + "（" + (previous?.checked_at ? "上次 " + timeText(previous.checked_at) : "本次已记录") + "）。";
}
function renderReport(report, safety) {
  $("monitor").className = "monitor level-" + safety.level; $("overall-title").textContent = safety.label; $("overall-badge").textContent = safety.badge;
  $("overall-badge").className = "chip " + chipClass(safety.level); $("overall-summary").textContent = safety.summary;
  $("overall-icon").textContent = { pass: "✓", medium: "!", high: "×", unknown: "?" }[safety.level] || "?";
  $("live-updated").textContent = timeText(report.generated_at);
  const primary = $("primary-action"); if (safety.primary) { primary.textContent = safety.primary.label + " ↓"; primary.href = safety.primary.target; primary.hidden = false; } else primary.hidden = true;
  $("exit-change").textContent = rememberExit(report); $("exit-change").hidden = false;
  renderIdentity(report); renderGuidance(safety); renderCards(report); saveHistory(report, safety);
}

async function runLive() {
  if (running) return;
  running = true; clearTimeout(autoTimer); clearInterval(countdownTimer);
  $("live-refresh").disabled = $("ai-refresh").disabled = true; $("export").disabled = true;
  $("live-refresh").querySelector("span").textContent = "检测中…"; $("live-progress").textContent = currentReport ? "正在复测，已有结果保留到新报告返回。" : "正在直接识别你的出口并连接四家服务…";
  const slowTimer = setTimeout(() => { $("live-progress").textContent = "部分第三方响应较慢，仍在等待；已有结果不会被清除。"; }, 15000);
  try {
    if (!policy) {
      const [snapshot, codes, aliases] = await Promise.all([json("./live_regions.json"), json("./regions.json"), json("./country-aliases.json")]);
      policy = { snapshot, codes, aliases, verified: snapshot.snapshot_date || codes.verified_on || "未知" };
    }
    const egress = await getEgress();
    $("live-ip").textContent = egress.ip; $("live-progress").textContent = "已识别你的出口 " + egress.ip + "，正在核对服务 Trace、API 和 IP 档案…";
    const [ipquery, route, rir, ipv6, ...services] = await Promise.all([
      optional(() => ipQuery(egress.ip), "IPQuery"),
      optional(() => json("https://stat.ripe.net/data/prefix-overview/data.json?resource=" + encodeURIComponent(egress.ip)), "RIPEstat · BGP"),
      optional(() => json("https://stat.ripe.net/data/rir/data.json?resource=" + encodeURIComponent(egress.ip) + "&lod=2"), "RIPEstat · RIR"),
      optional(() => json("https://api6.ipify.org?format=json", 7000), "IPv6"),
      ...SERVICES.map((service) => collectService(service, egress))
    ]);
    if (route.status === "ok") route.data = route.data.data || {};
    if (rir.status === "ok") rir.data = rir.data.data || {};
    const report = { version: "public-1.0", generated_at: new Date().toISOString(), egress, ipquery, route, rir, ipv6, services };
    const safety = assessPublic(report); currentReport = { ...report, safety };
    renderReport(report, safety); $("export").disabled = false;
    $("live-progress").textContent = "检测完成 · " + timeText(report.generated_at) + " · 当前结果来自你的浏览器";
  } catch (error) {
    $("overall-title").textContent = currentReport ? safetyTitleOnError() : "暂时无法识别你的出口";
    $("overall-summary").textContent = "请确认浏览器可以访问 ipwho.is 和 ipapi.co，并检查广告拦截、隐私扩展或网络策略后重试。";
    $("live-progress").textContent = "本次检测未完成 · " + (error.message || "第三方请求失败");
  } finally {
    clearTimeout(slowTimer); running = false; $("live-refresh").disabled = $("ai-refresh").disabled = false;
    $("live-refresh").querySelector("span").textContent = "立即检测"; if (currentReport) $("export").disabled = false; scheduleAuto();
  }
}
function safetyTitleOnError() { return "复测未完成 · 保留上次结果"; }
function updateCountdown() {
  if (!nextRunAt || $("auto-interval").value === "0") return;
  const seconds = Math.max(0, Math.ceil((nextRunAt - Date.now()) / 1000));
  $("next-refresh").textContent = "下次自动检测 " + String(Math.floor(seconds / 60)).padStart(2, "0") + ":" + String(seconds % 60).padStart(2, "0");
}
function scheduleAuto() {
  clearTimeout(autoTimer); clearInterval(countdownTimer); const minutes = Number($("auto-interval").value);
  if (!minutes) { nextRunAt = 0; $("next-refresh").textContent = "自动检测已关闭"; return; }
  nextRunAt = Date.now() + minutes * 60000; updateCountdown(); countdownTimer = setInterval(updateCountdown, 1000);
  autoTimer = setTimeout(() => { if (document.hidden) scheduleAuto(); else runLive(); }, minutes * 60000);
}
function exportReport() {
  if (!currentReport) return;
  const data = { ...currentReport, user_observations: manualResults };
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = node("a"); a.href = url; a.download = "IPAtlas-Public-" + currentReport.egress.ip.replaceAll(":", "_") + ".json"; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function paintNav(section) {
  document.querySelectorAll(".mast nav a").forEach((a) => { const selected = a.hash === section; a.classList.toggle("nav-current", selected); if (selected) a.setAttribute("aria-current", "location"); else a.removeAttribute("aria-current"); });
}
function syncNav() {
  const mast = document.querySelector(".mast").offsetHeight; const padding = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0; let section = "#monitor";
  for (const a of document.querySelectorAll(".mast nav a")) { const target = document.querySelector(a.hash); const margin = parseFloat(getComputedStyle(target).scrollMarginTop) || 0; if (target.getBoundingClientRect().top <= Math.max(mast + 28, padding + margin + 8)) section = a.hash; }
  paintNav(section);
}
let navFrame = null;
function queueNav() { if (!navFrame) navFrame = requestAnimationFrame(() => { navFrame = null; syncNav(); }); }

$("live-refresh").addEventListener("click", runLive); $("ai-refresh").addEventListener("click", runLive); $("export").addEventListener("click", exportReport);
$("auto-interval").addEventListener("change", () => { try { localStorage.setItem("ipatlas:public-auto", $("auto-interval").value); } catch {} scheduleAuto(); });
$("clear-history").addEventListener("click", () => { history = []; try { localStorage.removeItem("ipatlas:public-history"); } catch {} renderHistory(); });
window.addEventListener("scroll", queueNav, { passive: true }); window.addEventListener("resize", queueNav); window.addEventListener("hashchange", queueNav);
document.addEventListener("visibilitychange", () => { if (!document.hidden && nextRunAt && Date.now() >= nextRunAt) runLive(); });
try {
  const saved = JSON.parse(localStorage.getItem("ipatlas:public-history") || "[]"); history = Array.isArray(saved) ? saved.filter((item) => validIP(item.ip) && Number.isFinite(Date.parse(item.checked_at))).slice(0, 12) : [];
  const interval = localStorage.getItem("ipatlas:public-auto"); if (["0", "5", "15", "30"].includes(interval)) $("auto-interval").value = interval;
} catch { history = []; }
renderHistory(); syncNav(); $("service").className = "service online"; runLive();
