"""Conservative, actionable presentation of network evidence.

Every notice carries its own evidence link and next step. Network attributes are
never presented as proof that an account has been or will be restricted.
"""

from __future__ import annotations

from typing import Any


def _factor(factors: list[dict[str, Any]], severity: str, code: str, title: str, detail: str,
            action: str, target: str, link_label: str, next_step: str | None = None,
            external_url: str | None = None, external_label: str | None = None) -> dict[str, Any]:
    item = {"id": code, "severity": severity, "title": title, "detail": detail, "action": action,
            "target": target, "link_label": link_label, "next_step": next_step or action,
            "external_url": external_url, "external_label": external_label}
    factors.append(item)
    return item


def _service_action(service: dict[str, Any], name: str, item: dict[str, Any]) -> str:
    short = service.get("short_name") or "该服务"
    reason = item.get("reason")
    status = item.get("http_status")
    if name == "region" and reason == "external_policy":
        return ("打开 Grok 官方说明，核对其随 X 提供的地区范围，再用正常浏览器访问 grok.com。"
                "当前 GeoIP 只用于展示出口参考位置，不单独判为支持或不支持。")
    if name == "region" or reason == "region":
        return ("先打开官方地区名单，核对服务 Trace / GeoIP 报告的出口国家是否受支持。若定位互相矛盾，先复核数据库；"
                "若实际所在地或账号资格不符合条款，不要继续尝试绕过限制。")
    if name == "web" and reason == "blocked":
        return (f"用本步骤的“打开官网”按钮正常访问一次，保存页面上的完整提示；再核对官方状态与地区名单。"
                "不要连续刷新或频繁更换节点，避免增加新的环境变化。")
    if name == "web" and reason == "automated_denied":
        return (f"这个 HTTP {status or '403'} 只来自无 Cookie、无浏览器会话的本地自动化请求。请先点击本步骤的官网按钮："
                "如果能正常打开，在“我的浏览器实测”中选择“网页可正常打开”或“已成功对话”，无需因此更换 IP；"
                "只有正常浏览器也出现相同错误时，再保存完整提示并核对官方状态。")
    if name == "web" and reason == "denied":
        return (f"先用本步骤的“打开官网”按钮正常访问一次，确认浏览器是否同样出现 HTTP {status or '403'}。"
                "再查看官方状态；若官网也出现相同提示，记录完整页面并停止频繁重试。网页被拒绝与 API 可达是两件事。")
    if name == "web" and reason == "connection":
        return ("先确认本机网络可访问其他网站，再检查该域名的 DNS 和代理分流规则；查看官方状态后重试一次。"
                "这只是连接失败证据，不代表 IP 或账号被封。")
    if name == "web" and reason == "challenge":
        return ("这是自动化请求收到的安全验证，不是你的正常浏览器结果。先点击官网按钮：如果能直接打开，在我的浏览器实测中记录“网页可正常打开”或“已成功对话”，无需换 IP；"
                "只有正常浏览器也反复出现验证时，才需要保持出口稳定并核对共享出口使用情况。不要通过脚本绕过验证。")
    if name == "api" and reason == "invalid_key":
        return ("检查服务端环境变量中的 API Key、项目权限和额度，修正后重新检测一次。不要在网页中粘贴 Key，也不要连续尝试不同 Key。")
    if name == "api" and reason == "connection":
        return ("检查 API 域名的 DNS、代理分流和本机网络，再重试一次。匿名 API 连接失败不能用于判断账号状态。")
    if name == "api" and reason == "denied":
        return ("打开官方文档核对 API 权限、账号状态和地区要求。匿名 403 与有效 Key 的 403 含义不同，请结合“鉴权是否尝试”判断。")
    if name == "dns":
        return ("检查本机 DNS 和代理配置，确认该官方域名能解析；不要直接改用陌生 IP 代替域名。恢复后重新检测。")
    if name == "service_status":
        return ("打开官方状态页确认故障范围，等待服务恢复后再测。这属于平台可用性问题，不需要仅因此更换 IP。")
    if name == "route":
        return ("检查代理或分流规则中该服务实际使用的节点，并在一次使用期间保持出口稳定。通用 IP 的信誉不能代替该专属出口的信誉。")
    if reason == "limited":
        return ("暂停频繁重试，核对账号配额和平台限流说明，稍后恢复正常请求。HTTP 429 不等于封禁。")
    return f"打开 {short} 卡片核对状态码和响应说明，再按对应项目处理；不要仅凭综合状态更换 IP。"


def _service_issue(service: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    # Region and explicit web/API responses are more actionable than a generic summary.
    for name in ("region", "web", "api", "dns", "service_status", "route"):
        item = service.get(name) or {}
        if item.get("status") == "fail":
            return name, item
    for name in ("web", "api", "route", "service_status"):
        item = service.get(name) or {}
        if item.get("status") == "warn":
            return name, item
    for name in ("region", "web", "api"):
        item = service.get(name) or {}
        if item.get("status") == "unknown":
            return name, item
    return None


def _service_title(service: dict[str, Any], name: str, item: dict[str, Any]) -> str:
    status = item.get("http_status")
    if name == "region":
        if item.get("reason") == "external_policy":
            return "可用地区需按 X 官方范围复核"
        return "出口地区不受支持" if item.get("status") == "fail" else "出口地区待核对"
    if name == "web":
        return {"blocked": "自动化请求被官网防火墙阻断", "denied": f"网页被拒绝（HTTP {status or '未知'}）",
                "automated_denied": f"自动化网页探测未确认（HTTP {status or '未知'}）",
                "connection": "网页连接失败", "challenge": "自动化请求收到安全验证",
                "limited": "网页请求被限流"}.get(item.get("reason"), "网页检测未通过")
    if name == "api":
        return {"invalid_key": "API Key 未通过鉴权", "connection": "API 连接失败",
                "region": "API 返回地区限制", "denied": f"API 访问被拒绝（HTTP {status or '未知'}）",
                "limited": "API 请求被限流"}.get(item.get("reason"), "API 检测未通过")
    if name == "dns":
        return "DNS 解析失败"
    if name == "service_status":
        return "官方报告服务异常"
    if name == "route":
        return "专属出口或分流需核对"
    return "检测未通过"


def assess(live: dict[str, Any], ip_report: dict[str, Any] | None) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []
    services = []
    egress = live.get("egress") or {}

    if egress.get("status") != "pass" or not egress.get("ip"):
        _factor(factors, "unknown", "egress-missing", "本机公网出口未识别",
                "未取得本机公网出口，因此无法可靠核对该 IP 的地区和信誉。",
                "先确认本机可以访问互联网和 ipwho.is / ipapi.co；若使用代理，确认本地 Python 服务也经过预期网络，然后点击“立即检测”。",
                "#monitor", "返回实时检测", "检查本机互联网与代理连接，然后重新检测。")

    if ip_report and ip_report.get("public"):
        reputation = ip_report.get("reputation") or {}
        grade = reputation.get("grade")
        if grade == "alert":
            _factor(factors, "high", "reputation-drop", "通用出口命中高风险网段",
                    "Spamhaus DROP 等公开证据收录了覆盖该通用出口的网段；需要先看命中范围和更新时间。",
                    "打开 IP 档案查看命中网段、来源和时间。如为共享或服务商出口，联系网络提供方核查滥用；不要只凭一次命中判断账号状态。",
                    "#report-section", "查看高风险网段证据", "先查看 IP 档案中的具体命中网段和来源。")
        elif grade == "warn":
            _factor(factors, "medium", "reputation-abuse", "通用出口存在公开滥用记录",
                    "公开举报或攻击清单包含该通用出口；这不等同于 AI 平台已经限制你的账号。",
                    "打开 IP 档案核对举报数量、清单和时间。如为共享出口，联系网络提供方处理来源滥用；同时保持正常、稳定的使用行为。",
                    "#report-section", "查看滥用记录", "先查看具体举报或攻击清单，不要只凭“纯净度”标签操作。")
        elif grade in {"unknown", "limited"}:
            _factor(factors, "low", "reputation-limited", "公开信誉证据不完整",
                    reputation.get("label") or "可用信誉来源较少，不能把未命中理解为绝对纯净。",
                    "展开数据源状态，确认是超时、限流还是未配置 AbuseIPDB。可以先使用其他项目结果，不必仅因缺少可选数据源而更换 IP。",
                    "#sources", "查看数据源状态")

        labels = {"proxy": "公开代理", "vpn": "VPN 出口", "tor": "Tor 出口", "hosting": "机房 / 托管"}
        for signal in ip_report.get("signals") or []:
            if signal.get("group") != "network":
                continue
            kind = signal.get("id")
            if signal.get("state") == "hit":
                severity = "medium" if kind in {"proxy", "vpn", "tor"} else "low"
                if kind == "hosting":
                    action = ("如果你正在使用云服务器或 VPS，这是预期属性，不需要仅因此更换 IP。继续保持出口稳定，"
                              "并以各平台官网的实际登录结果为准。")
                    next_step = "机房属性本身无需修复；如果这本来就是 VPS，可继续看平台实测结果。"
                elif kind == "tor":
                    action = "确认是否主动使用 Tor。Tor / 公开共享出口更容易触发额外验证，但不等于账号被封；不要频繁切换出口。"
                    next_step = "确认 Tor 是否为主动启用，并避免在使用过程中频繁切换出口。"
                else:
                    action = "确认代理或 VPN 是否由你主动启用，核对各 AI 域名是否走预期节点，并避免频繁切换节点。属性本身不是封禁证据。"
                    next_step = "确认代理 / VPN 配置符合预期，并保持同一服务出口稳定。"
                _factor(factors, severity, "network-" + str(kind), "检测到" + labels.get(kind, "网络属性"),
                        (signal.get("detail") or "来源报告了该网络属性") + "；属性本身不是封禁结论。",
                        action, "#report-section", "查看网络属性证据", next_step)
            elif signal.get("state") == "conflict":
                _factor(factors, "low", "network-" + str(kind) + "-conflict", labels.get(kind, "网络属性") + "来源分歧",
                        signal.get("detail") or "不同数据源结论不一致。",
                        "打开 IP 档案对照 IPQuery 与 proxycheck.io。来源分歧时保留“待确认”，不要选择性地相信较好看的结论。",
                        "#report-section", "对照两个数据源")
        comparison = ip_report.get("comparison") or {}
        if comparison.get("state") in {"different", "conflict"}:
            _factor(factors, "low", "location-mismatch", "IP 注册地与定位需核对",
                    comparison.get("label") or "地理来源存在差异。",
                    "展开“核对定位来源”，对照 RIR 登记、IPQuery 和 proxycheck.io。数据库滞后或 Anycast 都可能造成差异，不必仅因此换 IP。",
                    "#report-section", "核对注册地与定位")
    else:
        _factor(factors, "unknown", "ip-report-missing", "IP 信誉档案未完成",
                "实时服务结果仍可使用，但通用出口的公开信誉与网络属性尚未取得。",
                "展开数据源状态查看失败原因；确认本机可访问 IPQuery、proxycheck.io 和 RIPEstat 后重新检测。",
                "#sources", "查看数据源错误", "先查看哪个 IP 数据源失败，再决定是否重新检测。")

    service_factors: dict[str, dict[str, Any]] = {}
    timezone_notices: list[dict[str, Any]] = []
    for service in live.get("services") or []:
        service_id = service.get("id") or "unknown"
        short = service.get("short_name") or service_id
        issue = _service_issue(service)
        factor = None
        if issue:
            name, item = issue
            explicit = item.get("status") == "fail" and item.get("reason") == "region"
            severity = ("high" if explicit else "medium" if item.get("status") == "fail" else
                        "review" if item.get("status") == "unknown" or (name == "web" and item.get("reason") == "challenge") else "low")
            title = short + " · " + _service_title(service, name, item)
            detail = item.get("message") or service.get("summary") or "请查看分项目证据。"
            action = _service_action(service, name, item)
            next_step = action.split("；")[0].split("。")[0] + "。"
            factor = _factor(factors, severity, "service-" + service_id + "-" + name, title, detail,
                             action, "#service-" + service_id, "查看 " + short + " 原始证据", next_step,
                             external_url=service.get("web_url"), external_label="打开 " + short + " 官网 ↗")
            service_factors[service_id] = factor
        if factor and factor["severity"] == "high":
            state, label = "fail", "存在明确限制"
        elif service.get("overall") == "fail":
            state, label = "warn", "需要处理访问问题"
        elif service.get("overall") == "warn":
            state, label = "warn", ("需官网实测" if factor and factor["severity"] == "review" else "有需要复核的项目")
        elif service.get("overall") == "pass":
            state, label = "pass", "基础检测通过"
        else:
            state, label = "unknown", "证据不足"
        if not factor and service.get("overall") in {"fail", "warn"}:
            factor = _factor(factors, "medium" if service.get("overall") == "fail" else "low",
                             "service-" + service_id + "-general", short + " · 检测未完全通过",
                             service.get("summary") or "请查看分项目证据。",
                             "打开该服务卡片，优先处理标为“未通过”或“注意”的项目；不要只根据综合标签操作。",
                             "#service-" + service_id, "查看 " + short + " 检测项目")
            service_factors[service_id] = factor
        route = service.get("route") or {}
        if route.get("status") == "warn" and route.get("ip") and not factor:
            item = _factor(factors, "medium", "service-" + service_id + "-route", short + " · 可能使用不同服务出口",
                           route.get("message") or "专属出口与通用出口不同。", _service_action(service, "route", route),
                           "#service-" + service_id, "核对 " + short + " 分流",
                           "先核对该服务的代理分流规则，避免通用 IP 与实际服务 IP 不一致。")
            service_factors[service_id] = item
        timezone = service.get("timezone") or {}
        if timezone.get("status") == "warn":
            timezone_notices.append(service)
        services.append({"id": service_id, "state": state, "label": label,
                         "factor_id": service_factors.get(service_id, {}).get("id")})

    if timezone_notices:
        names = "、".join(service.get("short_name") or service.get("id") for service in timezone_notices)
        first = timezone_notices[0]
        _factor(factors, "low", "environment-timezone", "本机与出口时区不同" + (f"（{len(timezone_notices)} 个服务提示）" if len(timezone_notices) > 1 else ""),
                names + "：" + (first.get("timezone", {}).get("message") or "本机与出口时区偏移不同。"),
                "先确认本机已自动同步日期和时间。时区偏移不同只是环境提示，不需要仅因此更换 IP，也不要为绕过风控伪造设备信息。",
                "#service-" + (first.get("id") or "openai"), "查看时区说明",
                "只需确认本机时间自动同步；时区不同本身不是封禁证据。")

    order = {"high": 0, "medium": 1, "review": 2, "low": 3, "unknown": 4}
    factors.sort(key=lambda item: order.get(item["severity"], 4))
    severities = {factor["severity"] for factor in factors}
    primary = factors[0] if factors else None
    attention = sum(factor["severity"] in {"high", "medium"} for factor in factors)
    reviews = sum(factor["severity"] == "review" for factor in factors)
    notices = sum(factor["severity"] == "low" for factor in factors)
    missing = sum(factor["severity"] == "unknown" for factor in factors)
    passed = [service.get("short_name") for service in live.get("services") or []
              if next((item["state"] for item in services if item["id"] == service.get("id")), None) == "pass"]

    if "high" in severities:
        level = "high"
        label = primary["title"]
        badge = "优先核查" + (f" · 共 {attention} 项" if attention > 1 else "")
    elif "medium" in severities:
        level = "medium"
        label = primary["title"]
        badge = f"{attention} 项需处理" + (f" · {notices} 项提示" if notices else "")
    elif "review" in severities:
        level = "medium"
        label = primary["title"]
        badge = f"{reviews} 项需官网复核" + (f" · {notices} 项环境提示" if notices else "")
    elif "low" in severities:
        level = "medium"
        label = f"基础服务可用，有 {notices} 项环境提示"
        badge = "非阻断提示" + (f" · {missing} 项数据缺失" if missing else "")
    elif "unknown" in severities or not egress.get("ip") or not services:
        level, label, badge = "unknown", "关键检测数据不足", "需要补充数据"
    else:
        level, label, badge = "pass", "当前未见明显异常", "基础状态良好"

    if primary:
        summary = primary["next_step"]
        if passed:
            summary += " " + "、".join(passed) + " 基础检测通过。"
        if level == "medium" and notices:
            summary += " 其余环境提示不等于封禁。"
    elif level == "unknown":
        summary = "关键数据不足，请按下方缺失项检查网络和数据源后重新检测。"
    else:
        summary = "本次基础技术检测未发现明确限制或公开信誉命中，但仍不代表账号资格或未来不会被限制。"

    actions = [{"id": "action-" + factor["id"], "severity": factor["severity"], "title": factor["title"],
                "detail": factor["action"], "target": factor["target"], "link_label": factor["link_label"],
                "external_url": factor.get("external_url"), "external_label": factor.get("external_label")}
               for factor in factors if factor.get("action")]
    if not actions:
        actions.append({"id": "action-routine", "severity": "pass", "title": "保持稳定、合规地使用",
                        "detail": "无需执行修复。保持出口稳定，避免频繁切换节点；最终打开对应官网进行一次正常登录和对话测试。",
                        "target": "#platforms", "link_label": "查看平台检测", "external_url": None, "external_label": None})
    return {"level": level, "label": label, "badge": badge, "summary": summary,
            "primary_action": ({"target": "#" + actions[0]["id"], "label": "查看处理步骤：" + primary["title"]}
                               if primary and actions else None),
            "factors": factors[:12], "actions": actions[:8], "services": services,
            "recommendations": [action["detail"] for action in actions[:4]], "disclaimer": live.get("disclaimer", "")}
