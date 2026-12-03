"use strict";

const diagnostics = (() => {
  const carriers = {
    ct: ["中国电信", "AS4134", "219.141.136.10"],
    cu: ["中国联通", "AS4837", "202.106.0.20"],
    cm: ["中国移动", "AS9808", "211.136.28.231"]
  };
  const vendors = {
    openai: ["ChatGPT", "https://chatgpt.com/", "https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories"],
    claude: ["Claude", "https://claude.ai/", "https://www.anthropic.com/legal/supported-regions"],
    gemini: ["Gemini", "https://aistudio.google.com/", "https://ai.google.dev/gemini-api/docs/available-regions"],
    grok: ["Grok", "https://grok.com/", "https://help.x.com/en/using-x/about-grok"]
  };
  const ids = { forward: "run-forward", return: "run-return", local: "run-local" };
  const routes = { forward: null, return: null, local: null };
  const controllers = {};
  let report = null, generation = 0, local = false;
  let liveData = null, liveSafety = null, printDetails = [];
  let browserResults = {}, selfReports = {};

  function link(label, href) {
    const a = node("a", "source-link", label);
    a.href = href; a.target = "_blank"; a.rel = "noreferrer";
    return a;
  }

  function detailLine(parent, label, value) {
    const line = node("p", "hop-note");
    line.append(node("b", "", label + "  "), document.createTextNode(value));
    parent.append(line);
  }

  function routeCell(row, fallback, slot) {
    if (!row) return node("span", "pending-route", fallback);
    const detail = node("details", "hop-detail");
    detail.dataset.slot = slot;
    const summary = node("summary");
    const strong = node("strong", "", row.line || "骨干类型证据不足");
    const result = row.reached ? "已抵达" : row.public_hops ? "仅见部分路径" : row.hops.length ? "无公网应答" : "无样本";
    summary.append(strong, node("span", "chip " + (row.reached ? "clear" : "unknown"), result),
      node("span", "hop-expand", "⌄"));
    detail.append(summary);
    detailLine(detail, "实测路径", row.origin + " → " + row.target);
    detailLine(detail, "采样", timeText(row.checked_at) + " · " + row.method);
    detailLine(detail, "可见范围", row.public_hops + " 个公网跳点，" + row.mapped_hops + " 个查到 ASN");
    const premium = (row.markers || []).filter((m) => m.premium).map((m) => m.label);
    const mappedTransit = row.hops.some((h) => h.hop > 1 && h.ip && h.ip !== row.target && h.asns.length === 1);
    const premiumEvidence = premium.length ? "中间跳点确认经过 " + premium.join("、") :
      row.cn2_candidates?.length ? "出现 CN2 网段线索，详见下方跳点。" :
      mappedTransit ? "可识别的中间跳点中未见 CN2、9929 或 CMIN2 标记。" : "中间跳点的公开归属信息不足。";
    detailLine(detail, "精品骨干", premiumEvidence);
    if (row.detail) detail.append(node("p", "hop-note", row.detail));
    if (row.markers?.length) {
      for (const marker of row.markers) detail.append(node("p", "hop-note",
        marker.label + " · AS" + marker.asn + " · 第 " + marker.hops.join("、") + " 跳"));
    }
    if (row.cn2_candidates?.length) detail.append(node("p", "hop-note", "59.43 网段线索出现在第 " +
      row.cn2_candidates.join("、") + " 跳，所属精品产品仍需核实。"));
    if (row.hops.length) {
      const table = node("table", "hop-table");
      table.setAttribute("aria-label", "逐跳观测");
      const heading = table.createTHead().insertRow();
      ["跳", "响应地址", "ASN", "RTT"].forEach((label) => heading.append(node("th", "", label)));
      const body = table.createTBody();
      for (const h of row.hops) {
        const tr = body.insertRow();
        const latency = Number.isFinite(h.rtt_ms) ? h.rtt_ms + " ms" : h.below_one_ms ? "<1 ms" : "—";
        [h.hop, h.ip || (h.kind === "private" ? "内部地址" : "未应答"), h.asns.map((n) => "AS" + n).join(" / ") || "—", latency]
          .forEach((v) => tr.append(node("td", "", v)));
      }
      detail.append(table);
    }
    return detail;
  }

  function progress(dir, label) {
    const box = $(dir + "-progress");
    const data = routes[dir];
    box.replaceChildren();
    if (!data) return;
    let text = data.stage || "";
    if (data.source === "packaged_reference") text = "公开示例实测 · " + timeText(data.checked_at) + " · 仅适用于 1.1.1.1";
    else if (data.source === "imported") text = "已载入采集文件 · " + timeText(data.checked_at);
    else if (data.status === "done") text = "采样完成 · " + timeText(data.checked_at);
    box.append(node("b", "", label + "  "), document.createTextNode(text));
    if (data.raw_url && /^https:\/\/api\.globalping\.io\/v1\/measurements\/[\w-]+$/.test(data.raw_url)) {
      box.append(document.createTextNode("  "), link("探针原始记录 ↗", data.raw_url));
    }
  }

  function renderRoutes() {
    const open = new Set([...document.querySelectorAll(".hop-detail[open]")].map((el) => el.dataset.slot));
    const parent = $("route-rows");
    parent.replaceChildren();
    for (const [code, [name, asn, target]] of Object.entries(carriers)) {
      const tr = node("tr");
      const th = node("th", "", name);
      th.scope = "row"; tr.append(th);
      for (const dir of ["forward", "return"]) {
        const data = routes[dir];
        const value = data?.rows?.find((r) => r.carrier === code);
        const td = node("td"); td.dataset.direction = dir === "forward" ? "去程" : "回程";
        const caption = dir === "forward" ? "国内探针 " + asn : "北京节点 " + target;
        let state = data?.status === "running" ? "正在测量" : data?.status === "error" ? "未取得结果" : "待测";
        if (dir === "forward" && !report?.public) state = "等待公网目标";
        td.append(routeCell(value, state + " · " + caption, dir + code));
        tr.append(td);
      }
      parent.append(tr);
    }
    $("local-route").replaceChildren();
    $("route-extra").classList.toggle("has-local-result", Boolean(routes.local?.rows?.length));
    if (routes.local?.rows?.length) $("local-route").append(routeCell(routes.local.rows[0], "", "local"));
    document.querySelectorAll(".hop-detail").forEach((el) => { el.open = open.has(el.dataset.slot); });
    $("route-target").textContent = report?.public ? report.ip + "（" + report.family + "）" : "请查询一个公网 IP";
    const back = routes.return;
    const declared = back?.declared_origin_ip;
    let origin = back?.source === "imported" ? "导入文件 · " + (declared || "起点 IP 未填写") : "当前运行 IP Atlas 的机器";
    if (declared && report?.public && declared !== report.ip) origin += "（与查询 IP 不同）";
    $("return-origin").textContent = origin;
    for (const dir of Object.keys(ids)) {
      $(ids[dir]).disabled = Boolean(controllers[dir]) || (dir !== "return" && !report?.public) || (dir === "local" && !local);
    }
    progress("forward", "去程");
    progress("return", "回程");
    progress("local", "本机");
  }

  async function runRoute(dir) {
    if (controllers[dir] || (dir !== "return" && !report?.public)) return;
    const controller = new AbortController();
    controllers[dir] = controller;
    const target = dir === "return" ? null : report.ip;
    routes[dir] = { direction: dir, target, status: "running", stage: "正在提交测量", rows: [] };
    if (dir === "return") { $("import-status").textContent = ""; renderPlatforms(); }
    renderRoutes();
    const signal = controller.signal;
    try {
      let job = await resource("/api/routes/" + dir + (target ? "?ip=" + encodeURIComponent(target) : ""),
        { signal, method: "POST", headers: { "X-IPAtlas-Action": "measure" }, expected: 202, timeout: 12000 });
      const deadline = Date.now() + 235000;
      while (!signal.aborted) {
        if (job.direction !== dir || job.target !== target) throw new Error("返回的观测方向或目标不符");
        routes[dir] = job;
        if (job.status !== "running") break;
        progress(dir, dir === "forward" ? "去程" : dir === "return" ? "回程" : "本机");
        if (Date.now() >= deadline) throw new Error("浏览器等待超时，可再次点击以读取已有测量。");
        await new Promise((ok) => setTimeout(ok, 2000));
        if (signal.aborted) return;
        job = await resource("/api/routes/job?id=" + encodeURIComponent(job.id), { signal, timeout: 9000 });
      }
    } catch (error) {
      if (!signal.aborted) routes[dir] = { ...routes[dir], status: "error", stage: error.message, rows: [] };
    } finally {
      if (controllers[dir] === controller) { delete controllers[dir]; renderRoutes(); }
    }
  }

  function clearTarget() {
    generation++;
    report = null;
    for (const dir of ["forward", "local"]) {
      controllers[dir]?.abort(); delete controllers[dir]; routes[dir] = null;
    }
    renderRoutes(); renderPlatforms();
  }

  async function setReport(value, kind) {
    report = value;
    renderRoutes(); renderPlatforms();
    if (kind !== "example" || value.ip !== "1.1.1.1") return;
    const ticket = generation;
    try {
      const data = await resource("/route-example.json");
      if (generation === ticket && !routes.forward && data.source === "packaged_reference" && data.target === value.ip) {
        routes.forward = data; renderRoutes();
      }
    } catch { /* Live measurement remains available when the packaged sample cannot be read. */ }
  }

  function validImport(data) {
    if (data?.schema !== "ipatlas-route-v1" || data.direction !== "return" || !Array.isArray(data.rows) ||
        data.rows.length !== 3 || !Number.isFinite(Date.parse(data.checked_at))) return false;
    if (data.declared_origin_ip != null && (typeof data.declared_origin_ip !== "string" || data.declared_origin_ip.length > 64)) return false;
    if (data.platform_checks) {
      if (data.platform_checks.vantage !== "collector_host") return false;
      for (const vendor of ["openai", "claude"]) {
        for (const kind of ["web", "api"]) {
          const item = data.platform_checks.providers?.[vendor]?.[kind];
          if (!item || typeof item.label !== "string" || typeof item.state !== "string" || typeof item.evidence !== "string" ||
              !Number.isFinite(Date.parse(item.checked_at)) || (item.status != null && !Number.isInteger(item.status))) return false;
        }
      }
    }
    const seen = new Set();
    for (const row of data.rows) {
      if (!row || !Object.hasOwn(carriers, row.carrier) || seen.has(row.carrier) || row.target !== carriers[row.carrier][2] ||
          typeof row.origin !== "string" || typeof row.method !== "string" || typeof row.line !== "string" ||
          !Array.isArray(row.hops) || row.hops.length > 40 || !Array.isArray(row.markers) || !Array.isArray(row.cn2_candidates)) return false;
      seen.add(row.carrier);
      if (row.markers.some((m) => !m || !Array.isArray(m.hops) || !Number.isInteger(m.asn)) ||
          row.hops.some((h) => !h || !Number.isInteger(h.hop) || !Array.isArray(h.asns) || h.asns.some((v) => !Number.isInteger(v)))) return false;
    }
    return true;
  }

  async function importReturn() {
    const file = $("import-return").files[0];
    if (!file) return;
    try {
      if (file.size > 384 * 1024) throw new Error("报告文件过大");
      const data = JSON.parse(await file.text());
      if (!validImport(data)) throw new Error("请选择 IP Atlas 在 VPS 上采集的诊断 JSON");
      controllers.return?.abort(); delete controllers.return;
      routes.return = { ...data, status: "done", raw_url: null, source: "imported" };
      $("import-status").textContent = "已载入 " + file.name + (data.platform_checks ? "，三网回程和 AI 平台均已显示该 VPS 的采样。" : "，上方回程列显示该文件的采样。");
      renderRoutes(); renderPlatforms();
    } catch (err) { $("import-status").textContent = "导入失败 · " + err.message; }
    finally { $("import-return").value = ""; }
  }

  const level = (state) => ({ page: "clear", authenticated: "clear", auth_required: "info", challenge: "warn",
    denied: "warn", invalid_key: "warn", limited: "warn", region: "hit", upstream: "warn" }[state] || "unknown");

  function aiRow(label, state, title, evidence) {
    const row = node("div", "ai-row");
    const head = node("div", "ai-line");
    head.append(node("b", "", label), node("span", "chip " + state, title));
    row.append(head);
    if (evidence) row.append(node("p", "", evidence));
    return row;
  }

  function endpointRow(title, observation, pending, context = "") {
    const evidence = observation ? [context, observation.status != null && "HTTP " + observation.status,
      observation.evidence, timeText(observation.checked_at)].filter(Boolean).join(" · ") : "该采集文件没有此平台的结果";
    return aiRow(title, level(observation?.state), observation?.label || pending, evidence);
  }

  function renderPlatforms() {
    const area = $("ai-cards");
    area.replaceChildren();
    const statusLevel = (status) => ({ pass: "clear", warn: "warn", fail: "hit" }[status] || "unknown");
    const statusLabel = (status) => ({ pass: "通过", warn: "注意", fail: "未通过" }[status] || "待复核");
    for (const [vendor, [name, href, docs]] of Object.entries(vendors)) {
      const service = liveData?.services?.find((item) => item.id === vendor);
      const assessment = liveSafety?.services?.find((item) => item.id === vendor);
      const manual = selfReports[vendor];
      const manualFresh = manual && Date.parse(manual.checked_at) >= Date.parse(liveData?.generated_at || 0);
      const manualPositive = manualFresh && ["page", "chat", "login"].includes(manual.state);
      const displayAssessment = manualPositive && assessment?.label === "需官网实测" ?
        { state: "pass", label: manual.state === "chat" ? "本人确认可对话" : "本人确认网页可用" } : assessment;
      const relatedFactor = liveSafety?.factors?.find((item) => item.id === assessment?.factor_id);
      const linkedAction = liveSafety?.actions?.find((item) => item.id === "action-" + assessment?.factor_id);
      const card = node("article", "ai-card live-ai-card " + (displayAssessment?.state || "unknown"));
      card.id = "service-" + vendor;
      card.tabIndex = -1;
      const head = node("div", "ai-heading");
      const title = node("div", "ai-title-group");
      title.append(node("h3", "", name), node("span", "service-domain", new URL(href).hostname));
      head.append(title, node("span", "chip " + statusLevel(displayAssessment?.state), displayAssessment?.label || "等待检测"));
      card.append(head);
      const links = node("div", "ai-links");
      links.append(link("打开官网 ↗", href), link(vendor === "grok" ? "官方可用范围 ↗" : "地区名单 ↗", service?.region_source || docs),
        link("官方状态 ↗", service?.status_url || href));
      if (linkedAction) {
        const actionLink = node("a", "service-action-link", "处理建议 ↑");
        actionLink.href = "#" + linkedAction.id;
        links.append(actionLink);
      }
      card.append(links);
      if (service) {
        card.append(node("p", "service-summary", manualPositive ?
          name + " 已由你记录为“" + manual.label + "”；自动化原始证据保留在下方。" : relatedFactor?.title || service.summary));
        if (["automated_denied", "challenge"].includes(service.web?.reason)) {
          const note = node("div", "automation-note");
          note.append(node("b", "", "这不是你的正常浏览器实测结果"),
            node("p", "", "本地 Python 不带 Cookie、登录会话或完整浏览器行为。官网防护可能拒绝自动化请求或返回安全验证，而你的正常浏览器仍可访问。请以官网实测为准，不要仅因此更换 IP。"));
          card.append(note);
        }
        const actual = service.service_egress || {};
        const routeEvidence = [service.route?.message,
          actual.ip && "GeoIP " + [actual.country, actual.region, actual.city].filter(Boolean).join(" / "),
          service.trace?.colo && "CF 节点 " + service.trace.colo].filter(Boolean).join(" · ");
        card.append(aiRow("地区支持", statusLevel(service.region?.status), statusLabel(service.region?.status), service.region?.message));
        card.append(aiRow("专属出口 / 分流", statusLevel(service.route?.status), statusLabel(service.route?.status), routeEvidence));
        card.append(aiRow("DNS 解析", statusLevel(service.dns?.status), statusLabel(service.dns?.status),
          [service.dns?.message, service.dns?.addresses?.join(", ")].filter(Boolean).join(" · ")));
        card.append(aiRow("官网（自动化探测）", statusLevel(service.web?.status),
          (service.web?.http_status ? "HTTP " + service.web.http_status : statusLabel(service.web?.status)),
          [service.web?.message, Number.isFinite(service.web?.latency_ms) && service.web.latency_ms + " ms"].filter(Boolean).join(" · ")));
        card.append(aiRow("模型 API", statusLevel(service.api?.status),
          (service.api?.http_status ? "HTTP " + service.api.http_status : statusLabel(service.api?.status)),
          [service.api?.message, Number.isFinite(service.api?.latency_ms) && service.api.latency_ms + " ms"].filter(Boolean).join(" · ")));
        card.append(aiRow("时区环境", statusLevel(service.timezone?.status), statusLabel(service.timezone?.status), service.timezone?.message));
        card.append(aiRow("官方故障状态", statusLevel(service.service_status?.status), statusLabel(service.service_status?.status), service.service_status?.message));
      } else {
        card.append(aiRow("本机服务检测", "unknown", "等待结果", "首次检测或重新检测完成后显示逐项证据。"));
      }
      if (report?.query_mode === "manual" && report?.platform_regions) {
        const region = report.platform_regions.providers?.[vendor];
        const location = report.platform_regions.countries?.map(countryText).join(" / ");
        card.append(aiRow("指定 IP 地区（仅名单）", region?.state === "listed" ? "info" : "unknown", region?.label || "待核对",
          report.ip + " · " + (location || "定位未知") + "；不是该 IP 的实时平台请求"));
      }
      const imported = routes.return?.source === "imported" && routes.return.platform_checks;
      if (imported?.providers?.[vendor]) {
        const origin = routes.return.declared_origin_ip;
        let context = origin ? "采集者标注 " + origin : "文件未标注出口 IP";
        if (origin && report?.public && origin !== report.ip) context += "（与查询 IP 不同）";
        for (const [kind, title] of [["web", "采集 VPS · 网页"], ["api", "采集 VPS · API"]])
          card.append(endpointRow(title, imported.providers[vendor][kind], "未采集", context));
      }
      const b = browserResults[vendor];
      card.append(aiRow("本浏览器 · 连通", b?.state === "opaque" ? "info" : "unknown",
        b?.label || "待测", b ? b.evidence + " · " + timeText(b.checked_at) : "点击上方“测当前浏览器连通”；跨站响应不开放 HTTP 内容。"));
      const label = node("label", "manual-outcome", "我的浏览器实测（本人记录）");
      const select = node("select");
      for (const [value, caption] of [["", "尚未验证"], ["chat", "已成功对话"], ["page", "网页可正常打开"], ["login", "仅进入登录页"],
        ["challenge", "出现验证页"], ["region", "官网提示地区受限"], ["other", "其他访问错误"]]) {
        const option = node("option", "", caption); option.value = value; select.append(option);
      }
      select.value = selfReports[vendor]?.state || "";
      select.addEventListener("change", () => {
        if (select.value) selfReports[vendor] = { state: select.value, label: select.selectedOptions[0].textContent,
          checked_at: new Date().toISOString(), vantage: "user_browser_manual" };
        else delete selfReports[vendor];
        renderPlatforms();
      });
      label.append(select); card.append(label);
      if (selfReports[vendor]) card.append(node("p", "hop-note", selfReports[vendor].label + " · " + timeText(selfReports[vendor].checked_at)));
      area.append(card);
    }
    $("ai-short").textContent = liveData ? liveData.services.map((service) => service.short_name + " " + statusLabel(service.overall)).join(" · ") :
      "等待本机实时检测结果";
  }

  async function runBrowser() {
    const button = $("ai-browser");
    button.disabled = true;
    try {
      await Promise.all(Object.entries(vendors).map(async ([key, [, url]]) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 6500);
        const start = performance.now();
        try {
          const res = await fetch(url, { mode: "no-cors", credentials: "omit", cache: "no-store",
            referrerPolicy: "no-referrer", signal: controller.signal });
          if (res.type !== "opaque") throw new Error("unexpected response");
          browserResults[key] = { state: "opaque", label: "收到跨站响应", evidence: "浏览器未开放 HTTP 状态或页面内容" };
        } catch {
          browserResults[key] = { state: "unobserved", label: "无法确认", evidence: "请求超时、网络或浏览器策略可能影响观测" };
        } finally {
          clearTimeout(timer);
          Object.assign(browserResults[key], { ms: Math.round(performance.now() - start),
            checked_at: new Date().toISOString(), vantage: "browser", url });
        }
      }));
    } finally { button.disabled = false; renderPlatforms(); }
  }

  function printOpen(open) {
    if (open) {
      printDetails = [...document.querySelectorAll(".hop-detail, #route-extra.has-local-result")].filter((el) => !el.open);
      printDetails.forEach((el) => { el.open = true; });
    } else { printDetails.forEach((el) => { el.open = false; }); printDetails = []; }
  }

  function init() {
    for (const dir of Object.keys(ids)) $(ids[dir]).addEventListener("click", () => runRoute(dir));
    $("import-return").addEventListener("change", importReturn);
    $("vps-ai-help").addEventListener("click", () => { $("route-extra").open = true; });
    $("ai-refresh").addEventListener("click", runLive);
    $("ai-browser").addEventListener("click", runBrowser);
    renderRoutes(); renderPlatforms();
  }
  return { init, setReport, clearTarget, printOpen,
    setLive(value, safety) { liveData = value; liveSafety = safety; renderPlatforms(); },
    localConsole(value) { local = Boolean(value); $("local-route-control").hidden = !local; renderRoutes(); },
    snapshot() { return { route_measurements: routes, platform_checks: { server: liveData,
      collected_vps: routes.return?.platform_checks || null, browser: browserResults, user_observations: selfReports } }; }
  };
})();
