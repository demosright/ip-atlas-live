"""Live, unprivileged diagnostics for the machine running the local server.

The probes are intentionally evidence-based: network reachability is not an account
eligibility or anti-ban verdict. No browser-supplied credentials are accepted.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

APP_NAME = "IP Atlas Live"
VERSION = "2.0.0"
TIMEOUT = 8
DISCLAIMER = (
    "本工具只评估当前出口网络的技术状态，不代表你的实际所在地、账号、组织或支付方式符合服务条款，"
    "也不能预测或保证账号不会被限制。"
)
COMMON_UNSUPPORTED = {"china", "hongkong", "macau", "macao"}
COUNTRY_ALIASES = {
    "unitedstatesofamerica": "unitedstates", "usa": "unitedstates", "us": "unitedstates",
    "greatbritain": "unitedkingdom", "uk": "unitedkingdom", "thebahamas": "bahamas",
    "thegambia": "gambia", "czechrepublic": "czechia", "czechiaczechrepublic": "czechia",
    "turkey": "turkiye", "turkiyeturkey": "turkiye", "eswatiniswaziland": "eswatini",
    "swaziland": "eswatini", "holyseevaticancity": "vaticancity", "holysee": "vaticancity",
    "timorlesteeasttimor": "timorleste", "easttimor": "timorleste",
    "congobrazzaville": "congorepublic", "republicofthecongo": "congorepublic",
    "congorepublicofthe": "congorepublic", "congo": "congorepublic",
    "congodrc": "congodrc", "congodemocraticrepublicofdrc": "congodrc",
    "democraticrepublicofthecongo": "congodrc", "drcongo": "congodrc",
    "republicofcyprus": "cyprus", "republicofkorea": "southkorea", "korearepublicof": "southkorea",
    "ivorycoast": "cotedivoire", "capeverde": "caboverde", "bruneidarussalam": "brunei",
    "boliviaplurinationalstateof": "bolivia", "laopeoplesdemocraticrepublic": "laos",
    "republicofmoldova": "moldova", "moldovarepublicof": "moldova",
    "federatedstatesofmicronesia": "micronesia", "palestinianterritory": "palestine",
    "syrianarabrepublic": "syria", "unitedrepublicoftanzania": "tanzania",
    "tanzaniaunitedrepublicof": "tanzania", "venezuelabolivarianrepublicof": "venezuela",
    "vietnam-socialistrepublicof": "vietnam", "burma": "myanmar",
    "falklandislandsislasmalvinas": "falklandislands", "pitcairnislands": "pitcairn",
    "virginislandsus": "usvirginislands", "unitedstatesvirginislands": "usvirginislands",
    "virginislandsbritish": "britishvirginislands", "saintmartinfrenchpart": "saintmartin",
    "bonairesinteustatiusandsaba": "caribbeannetherlands",
}
SERVICES = [
    {
        "id": "openai", "name": "OpenAI / ChatGPT", "short_name": "ChatGPT",
        "host": "api.openai.com", "web_url": "https://chatgpt.com/",
        "trace_url": "https://chatgpt.com/cdn-cgi/trace", "api_url": "https://api.openai.com/v1/models",
        "status_url": "https://status.openai.com/", "status_api": "https://status.openai.com/api/v2/status.json",
        "region_source": "https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories",
        "anonymous_statuses": {401},
    },
    {
        "id": "claude", "name": "Anthropic / Claude", "short_name": "Claude",
        "host": "api.anthropic.com", "web_url": "https://claude.ai/",
        "trace_url": "https://claude.ai/cdn-cgi/trace", "api_url": "https://api.anthropic.com/v1/models",
        "status_url": "https://status.anthropic.com/", "status_api": "https://status.anthropic.com/api/v2/status.json",
        "region_source": "https://www.anthropic.com/legal/supported-regions", "anonymous_statuses": {401},
    },
    {
        "id": "gemini", "name": "Google / Gemini", "short_name": "Gemini",
        "host": "generativelanguage.googleapis.com", "web_url": "https://aistudio.google.com/",
        "trace_url": None, "api_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "status_url": "https://aistudio.google.com/status", "status_api": None,
        "region_source": "https://ai.google.dev/gemini-api/docs/available-regions", "anonymous_statuses": {400},
    },
    {
        "id": "grok", "name": "xAI / Grok", "short_name": "Grok",
        "host": "api.x.ai", "web_url": "https://grok.com/",
        "trace_url": "https://grok.com/cdn-cgi/trace", "api_url": "https://api.x.ai/v1/models",
        "status_url": "https://status.x.ai/", "status_api": None,
        "region_source": "https://help.x.com/en/using-x/about-grok", "anonymous_statuses": {401},
    },
]
ENV_NAMES = {
    "openai": ("IPATLAS_OPENAI_KEY", "OPENAI_API_KEY"),
    "claude": ("IPATLAS_ANTHROPIC_KEY", "ANTHROPIC_API_KEY"),
    "gemini": ("IPATLAS_GEMINI_KEY", "GEMINI_API_KEY"),
    "grok": ("IPATLAS_XAI_KEY", "XAI_API_KEY"),
}


def country_key(value: str) -> str:
    value = unicodedata.normalize("NFKD", value).casefold().replace("&", "and")
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    compact = "".join(ch for ch in value if ch.isalnum())
    if compact.startswith("ukraine"):
        return "ukraine"
    return COUNTRY_ALIASES.get(compact, compact)


def redact(text: Any, keys: dict[str, str] | None = None) -> str:
    result = str(text or "")
    for secret in (keys or {}).values():
        if secret:
            result = result.replace(secret, "<已隐藏>")
    result = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<已隐藏>", result)
    result = re.sub(r"\bAIza[A-Za-z0-9_-]{20,}\b", "<已隐藏>", result)
    return re.sub(r"\s+", " ", result).strip()


def body_message(body: str) -> str:
    try:
        data = json.loads(body)
        error = data.get("error", {}) if isinstance(data, dict) else {}
        if isinstance(error, dict):
            return str(error.get("message") or error.get("type") or "")[:240]
        if error:
            return str(error)[:240]
        if isinstance(data, dict):
            return str(data.get("message") or "")[:240]
    except (json.JSONDecodeError, AttributeError):
        pass
    return ""


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward API credentials to a different redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and urllib.parse.urlsplit(req.full_url).netloc != urllib.parse.urlsplit(newurl).netloc:
            for name in ("Authorization", "X-api-key", "X-goog-api-key"):
                redirected.remove_header(name)
        return redirected


def http_get(url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    started = time.monotonic()
    request_headers = {
        "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
        "User-Agent": "IPAtlasLive/2.0 (local network diagnostics)",
    }
    request_headers.update(headers or {})
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    opener = urllib.request.build_opener(SafeRedirect())
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            raw = response.read(131072)
            return {"status": response.status, "final_url": response.geturl(),
                    "body": raw.decode("utf-8", errors="replace"),
                    "latency_ms": round((time.monotonic() - started) * 1000), "error": ""}
    except urllib.error.HTTPError as exc:
        raw = exc.read(131072)
        return {"status": exc.code, "final_url": exc.geturl(), "body": raw.decode("utf-8", errors="replace"),
                "latency_ms": round((time.monotonic() - started) * 1000), "error": ""}
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, http.client.HTTPException, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"status": None, "final_url": url, "body": "",
                "latency_ms": round((time.monotonic() - started) * 1000), "error": redact(reason)}


def dns_check(host: str) -> dict[str, Any]:
    started = time.monotonic()
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = sorted({answer[4][0] for answer in answers})
        return {"status": "pass", "message": f"DNS 解析成功（{len(addresses)} 个地址）",
                "addresses": addresses[:8], "latency_ms": round((time.monotonic() - started) * 1000)}
    except OSError as exc:
        return {"status": "fail", "message": f"DNS 解析失败：{redact(exc)}", "addresses": [],
                "latency_ms": round((time.monotonic() - started) * 1000)}


def proxy_summary() -> str:
    proxies = urllib.request.getproxies()
    values = []
    for scheme in ("http", "https", "all"):
        value = proxies.get(scheme)
        if not value:
            continue
        parsed = urllib.parse.urlsplit(value if "://" in value else f"//{value}")
        host = parsed.hostname or "已配置"
        port = f":{parsed.port}" if parsed.port else ""
        values.append(f"{scheme}={host}{port}")
    return "；".join(values) if values else "未检测到 HTTP 代理；TUN / 路由模式不会显示在这里"


def offset_seconds(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        return int(value)
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", str(value or ""))
    if not match:
        return None
    seconds = int(match.group(2)) * 3600 + int(match.group(3)) * 60
    return seconds if match.group(1) == "+" else -seconds


def format_offset(seconds: int) -> str:
    sign = "+" if seconds >= 0 else "-"
    seconds = abs(seconds)
    return f"UTC{sign}{seconds // 3600:02d}:{seconds % 3600 // 60:02d}"


def get_egress(ip: str = "") -> dict[str, Any]:
    quoted = urllib.parse.quote(ip, safe="")
    primary_url = f"https://ipwho.is/{quoted}" if ip else "https://ipwho.is/"
    fallback_url = f"https://ipapi.co/{quoted}/json/" if ip else "https://ipapi.co/json/"
    response = http_get(primary_url)
    if response["status"] == 200:
        try:
            data = json.loads(response["body"])
            if data.get("success", True) and data.get("ip"):
                ipaddress.ip_address(data["ip"])
                connection = data.get("connection") or {}
                timezone = data.get("timezone") or {}
                return {"status": "pass", "ip": data.get("ip", ""), "country": data.get("country") or "",
                        "country_code": data.get("country_code") or "", "region": data.get("region") or "",
                        "city": data.get("city") or "", "org": connection.get("org") or connection.get("isp") or "",
                        "asn": connection.get("asn") or "", "timezone": timezone.get("id") or "",
                        "timezone_offset": offset_seconds(timezone.get("offset")), "source": "ipwho.is",
                        "message": "出口 IP 与地区获取成功"}
        except (json.JSONDecodeError, ipaddress.AddressValueError):
            pass
    fallback = http_get(fallback_url)
    if fallback["status"] == 200:
        try:
            data = json.loads(fallback["body"])
            if data.get("ip") and not data.get("error"):
                ipaddress.ip_address(data["ip"])
                return {"status": "pass", "ip": data.get("ip", ""), "country": data.get("country_name") or "",
                        "country_code": data.get("country_code") or "", "region": data.get("region") or "",
                        "city": data.get("city") or "", "org": data.get("org") or "", "asn": data.get("asn") or "",
                        "timezone": data.get("timezone") or "", "timezone_offset": offset_seconds(data.get("utc_offset")),
                        "source": "ipapi.co", "message": "出口 IP 与地区获取成功（备用数据源）"}
        except (json.JSONDecodeError, ipaddress.AddressValueError):
            pass
    return {"status": "fail", "ip": ip, "country": "", "country_code": "", "region": "", "city": "",
            "org": "", "asn": "", "timezone": "", "timezone_offset": None, "source": "ipwho.is / ipapi.co",
            "message": redact(f"无法获取出口信息：{response['error'] or response['status']}；{fallback['error'] or fallback['status']}")}


def ipv6_check() -> dict[str, Any]:
    result = http_get("https://api6.ipify.org?format=json")
    if result["status"] == 200:
        try:
            ip = json.loads(result["body"]).get("ip", "")
            ipaddress.IPv6Address(ip)
            return {"status": "pass", "ip": ip, "message": f"检测到 IPv6 出口：{ip}；这只是网络能力，不等同于泄漏"}
        except (json.JSONDecodeError, ipaddress.AddressValueError):
            pass
    return {"status": "unknown", "ip": "", "message": "未检测到 IPv6 出口；也可能由代理、运营商或探测失败导致"}


def trace_check(url: str | None) -> dict[str, Any]:
    if not url:
        return {"status": "unknown", "message": "该服务没有同类 Cloudflare Trace，按通用出口评估", "ip": "", "loc": ""}
    result = http_get(url)
    status = result["status"]
    if status == 200:
        entries = dict(line.split("=", 1) for line in result["body"].splitlines() if "=" in line)
        ip = entries.get("ip", "")
        try:
            ipaddress.ip_address(ip)
            return {"status": "pass", "message": f"Cloudflare Trace：{ip}，地区 {entries.get('loc') or '未知'}，节点 {entries.get('colo') or '未知'}，WARP {entries.get('warp') or '未知'}",
                    "ip": ip, "loc": entries.get("loc", ""), "colo": entries.get("colo", ""),
                    "warp": entries.get("warp", ""), "tls": entries.get("tls", ""),
                    "latency_ms": result["latency_ms"]}
        except ipaddress.AddressValueError:
            pass
    if status in {401, 403, 451}:
        outcome, message = "fail", f"服务 Trace 访问被拒绝（HTTP {status}）"
    else:
        outcome, message = "warn", f"未能取得服务专属 Trace：{result['error'] or f'HTTP {status}'}"
    return {"status": outcome, "message": message, "ip": "", "loc": "", "latency_ms": result["latency_ms"]}


def route_result(trace: dict[str, Any], generic: dict[str, Any]) -> dict[str, Any]:
    result = dict(trace)
    if trace["status"] != "pass":
        return result
    generic_ip = generic.get("ip", "")
    service_ip = trace.get("ip", "")
    if generic_ip and service_ip:
        if generic_ip == service_ip:
            result["message"] = f"服务专属出口与通用出口一致：{service_ip}；{trace.get('loc') or '地区未知'}"
        else:
            result["status"] = "warn"
            result["message"] = f"服务专属出口与通用出口不同：{service_ip} vs {generic_ip}；可能存在分流，已按服务出口复核地区"
    generic_cc = (generic.get("country_code") or "").upper()
    trace_cc = (trace.get("loc") or "").upper()
    if generic_cc and trace_cc and generic_cc != trace_cc:
        result["status"] = "warn"
        result["message"] += f"；GeoIP 国家 {generic_cc} 与 Cloudflare 地区 {trace_cc} 不一致，数据库可能存在偏差"
    return result


def timezone_check(geo: dict[str, Any]) -> dict[str, str]:
    remote_offset = geo.get("timezone_offset")
    if remote_offset is None:
        return {"status": "unknown", "message": "出口时区未知"}
    local_delta = dt.datetime.now().astimezone().utcoffset()
    local_offset = int(local_delta.total_seconds()) if local_delta else 0
    remote_tz = geo.get("timezone") or "出口所在地时区"
    if local_offset == remote_offset:
        return {"status": "pass", "message": f"本机与出口时区偏移一致：{format_offset(local_offset)}（{remote_tz}）；不代表风控结论"}
    return {"status": "warn", "message": f"本机 {format_offset(local_offset)}，出口 {remote_tz} {format_offset(remote_offset)}；仅提示环境差异，不建议为绕过风控伪造设备信息"}


def load_region_snapshot() -> dict[str, Any]:
    path = Path(__file__).resolve().with_name("live_regions.json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"snapshot_date": "未知", "providers": {}}


def region_result(provider: str, country: str, snapshot: dict[str, Any], country_code: str = "") -> dict[str, str]:
    if provider == "grok":
        place = country or country_code.upper() or "未知"
        return {"status": "unknown", "reason": "external_policy",
                "message": f"当前出口地区为 {place}。Grok 官方说明其可用国家随 X 的可用范围变化，未使用未经验证的国家列表；请通过官方说明和 grok.com 实测复核。"}
    if country_code.upper() in {"CN", "HK", "MO"}:
        return {"status": "fail", "reason": "region",
                "message": f"服务 Trace 报告出口地区为 {country_code.upper()}，不在该服务官方支持名单中"}
    if not country:
        return {"status": "unknown", "reason": "missing", "message": "出口地区未知，无法与官方名单比对"}
    provider_data = snapshot.get("providers", {}).get(provider, {})
    supported = {country_key(item) for item in provider_data.get("supported", [])}
    key = country_key(country)
    date = snapshot.get("snapshot_date", "未知")
    if key in supported:
        return {"status": "pass", "reason": "listed",
                "message": f"出口地 {country} 在 {date} 名单快照中；仅指出口地，不代表实际所在地或账号资格"}
    if key in COMMON_UNSUPPORTED:
        return {"status": "fail", "reason": "region", "message": f"出口地 {country} 不在该服务当前官方支持名单中"}
    return {"status": "unknown", "reason": "unmatched",
            "message": f"未能将 {country} 可靠匹配到内置名单，请打开官方地区名单人工复核"}


def web_check(url: str) -> dict[str, Any]:
    result = http_get(url)
    status = result["status"]
    body = result["body"].casefold()
    final_url = result["final_url"]
    detail = body_message(result["body"])
    if status is None:
        outcome, reason, message = "fail", "connection", f"网页连接失败：{result['error']}"
    elif "available-region" in final_url or "unsupported-country" in final_url:
        outcome, reason, message = "fail", "region", "网页被重定向到地区限制页面"
    elif "sorry, you have been blocked" in body or "error 1020" in body:
        outcome, reason, message = "fail", "blocked", "自动化请求被官网防火墙阻断；不代表正常浏览器或账号也被阻断"
    elif "cf-chl" in body or "just a moment..." in body or "challenge-platform" in body:
        outcome, reason, message = "warn", "challenge", "自动化请求收到安全/人机验证页；正常浏览器可能仍可打开，需官网实测"
    elif status == 451:
        outcome, reason, message = "fail", "region", "网页返回 HTTP 451，通常与法律或地区限制有关，请通过官方名单和正常浏览器复核"
    elif status in {401, 403}:
        outcome, reason, message = "unknown", "automated_denied", f"无 Cookie、无浏览器会话的自动化请求收到 HTTP {status}；可能是官网防护或访问控制，不能据此判断你的浏览器、IP 或账号不可用"
    elif status == 429:
        outcome, reason, message = "warn", "limited", "网页请求受到速率限制（HTTP 429）"
    elif 200 <= status < 400:
        outcome, reason, message = "pass", "reachable", f"网页入口可访问（HTTP {status}）"
    elif status >= 500:
        outcome, reason, message = "warn", "upstream", f"网页服务端异常（HTTP {status}）"
    else:
        outcome, reason, message = "warn", "unknown", f"网页返回 HTTP {status}"
    if detail and outcome != "pass":
        message += f"；{redact(detail)}"
    return {"status": outcome, "reason": reason, "message": message, "http_status": status,
            "final_url": final_url, "latency_ms": result["latency_ms"]}


def api_check(service: dict[str, Any], api_key: str) -> dict[str, Any]:
    headers = {}
    if service["id"] == "openai" and api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    elif service["id"] == "claude":
        headers["anthropic-version"] = "2023-06-01"
        if api_key:
            headers["x-api-key"] = api_key
    elif service["id"] == "gemini" and api_key:
        headers["x-goog-api-key"] = api_key
    elif service["id"] == "grok" and api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    result = http_get(service["api_url"], headers)
    status = result["status"]
    detail = redact(body_message(result["body"]), {service["id"]: api_key})
    auth_attempted = bool(api_key)
    if status is None:
        outcome, reason, message = "fail", "connection", f"API 连接失败：{result['error']}"
    elif status == 200:
        outcome, reason = "pass", "authenticated" if auth_attempted else "reachable"
        message = "API 与 API Key 鉴权均通过" if auth_attempted else "API 可访问（HTTP 200）"
    elif not auth_attempted and status in service["anonymous_statuses"]:
        outcome, reason, message = "pass", "auth_required", f"API 可达（匿名响应 HTTP {status}，未验证账号）"
    elif status == 401 and auth_attempted:
        outcome, reason, message = "fail", "invalid_key", "API 已连接，但 API Key 未通过鉴权"
    elif status == 400 and auth_attempted and "api key" in detail.casefold():
        outcome, reason, message = "fail", "invalid_key", "API 已连接，但 API Key 未通过鉴权"
    elif not auth_attempted and status == 403 and detail and not any(
            word in detail.casefold() for word in ("country", "region", "location", "unsupported", "access restricted")):
        outcome, reason, message = "pass", "auth_required", "API 服务可达（匿名请求被拒绝 HTTP 403，未验证账号）"
    elif status == 403:
        outcome = "fail"
        if any(word in detail.casefold() for word in ("country", "region", "location")):
            reason, message = "region", "API 返回地区/位置限制（HTTP 403）"
        else:
            reason, message = "denied", "API 已连接，但访问被拒绝；可能涉及权限、账号或地区（HTTP 403）"
    elif status == 429:
        outcome, reason, message = "warn", "limited", "API 可达，但触发速率或配额限制（HTTP 429）"
    elif status is not None and status >= 500:
        outcome, reason, message = "warn", "upstream", f"API 已连接，但服务端返回 HTTP {status}"
    else:
        outcome, reason, message = "warn", "unknown", f"API 返回 HTTP {status}，需人工判断"
    if detail and outcome != "pass":
        message += f"；{detail}"
    return {"status": outcome, "reason": reason, "message": message, "http_status": status,
            "latency_ms": result["latency_ms"], "auth_attempted": auth_attempted}


def service_status_check(service: dict[str, Any]) -> dict[str, str]:
    if not service["status_api"]:
        return {"status": "unknown", "message": f"{service['short_name']} 状态页没有已适配的结构化状态接口，请打开官方状态页复核"}
    result = http_get(service["status_api"])
    if result["status"] != 200:
        return {"status": "unknown", "message": "官方故障状态暂时无法获取"}
    try:
        data = json.loads(result["body"])
        status = data.get("status", {})
        indicator = status.get("indicator", "unknown")
        description = status.get("description", "")
        if indicator == "none":
            return {"status": "pass", "message": f"官方状态：{description or '正常'}"}
        if indicator in {"major", "critical"}:
            return {"status": "fail", "message": f"官方报告故障：{description or indicator}"}
        return {"status": "warn", "message": f"官方状态提示：{description or indicator}"}
    except json.JSONDecodeError:
        return {"status": "unknown", "message": "官方故障状态返回格式无法识别"}


def run_checks(keys: dict[str, str] | None = None) -> dict[str, Any]:
    if keys is None:
        keys = {name: os.environ[env].strip() for name, names in ENV_NAMES.items()
                for env in names if os.environ.get(env, "").strip()}
    else:
        keys = {key: value.strip() for key, value in keys.items() if value.strip()}
    snapshot = load_region_snapshot()
    report: dict[str, Any] = {
        "tool": APP_NAME, "version": VERSION,
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "disclaimer": DISCLAIMER, "region_snapshot_date": snapshot.get("snapshot_date", "未知"),
        "proxy": proxy_summary(), "egress": {}, "ipv6": {}, "cloudflare_trace": {}, "services": [],
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=23) as pool:
        egress_future = pool.submit(get_egress)
        ipv6_future = pool.submit(ipv6_check)
        generic_trace_future = pool.submit(trace_check, "https://1.1.1.1/cdn-cgi/trace")
        futures: dict[str, dict[str, Any]] = {}
        for service in SERVICES:
            futures[service["id"]] = {
                "dns": pool.submit(dns_check, service["host"]),
                "trace": pool.submit(trace_check, service["trace_url"]),
                "web": pool.submit(web_check, service["web_url"]),
                "api": pool.submit(api_check, service, keys.get(service["id"], "")),
                "service_status": pool.submit(service_status_check, service),
            }
        report["egress"] = egress_future.result()
        report["ipv6"] = ipv6_future.result()
        report["cloudflare_trace"] = generic_trace_future.result()
        generic = report["egress"]
        for service in SERVICES:
            parts = {name: future.result() for name, future in futures[service["id"]].items()}
            trace = parts["trace"]
            service_ip = trace.get("ip", "")
            service_geo = pool.submit(get_egress, service_ip).result() if service_ip and service_ip != generic.get("ip", "") else generic
            parts["service_egress"] = service_geo
            parts["route"] = route_result(trace, generic)
            parts["region"] = region_result(service["id"], service_geo.get("country", ""), snapshot,
                                             trace.get("loc") or service_geo.get("country_code", ""))
            parts["timezone"] = timezone_check(service_geo)
            relevant = [parts["region"], parts["dns"], parts["route"], parts["web"], parts["api"], parts["service_status"]]
            if any(item["status"] == "fail" for item in relevant):
                overall = "fail"
                summary = ("API 基础检测通过，但网页入口等项目受限"
                           if parts["api"]["status"] == "pass" and parts["web"]["status"] == "fail" and parts["region"]["status"] != "fail"
                           else "当前存在阻断、故障或不支持项")
            elif (any(item["status"] == "warn" for item in relevant) or parts["region"]["status"] == "unknown" or
                  parts["web"]["status"] == "unknown" or parts["api"]["status"] == "unknown"):
                overall = "warn"
                summary = ("自动化网页探测未确认，请以正常浏览器官网实测为准"
                           if parts["web"]["status"] == "unknown" or parts["web"].get("reason") == "challenge"
                           else "基础连接有需要复核的项目")
            else:
                overall, summary = "pass", "基础技术检测通过"
            report["services"].append({"id": service["id"], "name": service["name"], "short_name": service["short_name"],
                                       "web_url": service["web_url"], "status_url": service["status_url"],
                                       "region_source": service["region_source"], "overall": overall,
                                       "summary": summary, **parts})
    return report
