"""Unprivileged probes to fixed official endpoints, with evidence for each verdict."""

import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .sources import ObservationCache, SourceError, utcnow


PLATFORMS = {
    "openai": {"name": "ChatGPT", "web": "https://chatgpt.com/", "api": "https://api.openai.com/v1/models",
               "hosts": {"chatgpt.com", "auth.openai.com"}, "key": "IPATLAS_OPENAI_KEY"},
    "claude": {"name": "Claude", "web": "https://claude.ai/", "api": "https://api.anthropic.com/v1/models?limit=1",
               "hosts": {"claude.ai", "claude.com", "www.anthropic.com", "www.claude.com"}, "key": "IPATLAS_ANTHROPIC_KEY"},
}
POLICY = json.loads(Path(__file__).with_name("regions.json").read_text(encoding="utf8"))
POLICY_CODES = {key: set(POLICY[key].split()) for key in PLATFORMS}
PLATFORM_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix="platform")
PLATFORM_CACHE = ObservationCache(12)


def region_policy(countries):
    codes = sorted(set(countries or []))
    records = {}
    for vendor, supported in POLICY_CODES.items():
        if len(codes) != 1:
            state, label = "unknown", "定位有分歧" if codes else "缺少定位国家"
        elif codes[0] == "UA":
            state, label = "conditional", "部分地区开放，须核对官方条件"
        elif codes[0] in supported:
            state, label = "listed", "官方支持名单已列出"
        else:
            state, label = "not_listed", "官方名单未单列"
        records[vendor] = {"state": state, "label": label, "source": POLICY[vendor + "_url"]}
    return {"countries": codes, "verified_on": POLICY["verified_on"], "providers": records}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def classify(vendor, kind, status, url, headers, body, has_key=False):
    path = urlsplit(url).path.lower()
    title_match = re.search(r"<title\b[^>]*>(.*?)</title\s*>", body, re.I | re.S)
    title = " ".join(unescape(title_match[1]).split())[:100] if title_match else ""
    try:
        data = json.loads(body) if kind == "api" else {}
    except ValueError:
        data = {}
    data = data if isinstance(data, dict) else {}
    error = data.get("error")
    error = error if isinstance(error, dict) else {}
    code = str(error.get("code") or error.get("type") or "").lower()
    message = str(error.get("message") or "").lower()
    if (headers.get("cf-mitigated", "").lower() == "challenge" or title.lower().startswith("just a moment") or
            (status in (403, 503) and "challenge-platform" in body.lower())):
        return "challenge", "需要浏览器验证", "检测请求收到了防护验证页"
    if (code in {"unsupported_country_region_territory", "unsupported_country", "region_not_supported"} or
            "unsupported-country" in path or "unavailable-in-region" in path or
            ("not available in your" in message and ("country" in message or "region" in message))):
        return "region", "服务提示地区受限", "官方响应包含地区限制标记"
    if vendor == "claude" and path.rstrip("/") == "/unavailable":
        return "denied", "官网提示暂不可用", "官方不可用页面没有说明原因"
    if status == 429:
        return "limited", "服务返回限流", "当前请求触发频率或配额限制"
    if kind == "api":
        auth_error = (code in {"authentication_error", "invalid_api_key", "missing_api_key"} or
                      any(term in message for term in ("authentication", "api key", "api-key", "bearer")))
        if status == 401 and auth_error:
            return ("invalid_key", "密钥未通过验证", "模型目录要求有效鉴权") if has_key else (
                "auth_required", "可达，要求密钥", "官方模型目录返回了结构化鉴权错误")
        if status == 200 and has_key and isinstance(data.get("data"), list):
            return "authenticated", "已获模型目录", "使用部署者配置的只读测试请求通过鉴权"
    elif status == 200 and title:
        if any(word in title.lower() for word in ("unavailable", "temporarily down", "maintenance", "access denied")):
            return "unknown", "官网提示暂不可用", "页面标题为 " + title
        name = PLATFORMS[vendor]["name"].lower()
        host = urlsplit(url).hostname
        product_hosts = {"chatgpt.com", "auth.openai.com"} if vendor == "openai" else {"claude.ai"}
        if host in product_hosts and (name in title.lower() or "log in" in title.lower() or "sign in" in title.lower()):
            return "page", "网页入口可达", "页面标题为 " + title
    if status in (401, 403, 451):
        return "denied", "请求被拒绝", "服务未给出可确认的地区原因"
    if status >= 500:
        return "upstream", "服务暂时异常", "官方端点或沿途网关返回服务器错误"
    return "unknown", "响应待核实", "未取得可验证的产品页面或模型目录"


def probe(vendor, kind):
    spec = PLATFORMS[vendor]
    url = spec[kind]
    key = (os.getenv(spec["key"]) or "").strip() if kind == "api" else ""
    headers = {"User-Agent": "IPAtlas/1.1", "Accept": "application/json" if kind == "api" else "text/html"}
    if kind == "api" and vendor == "claude":
        headers["anthropic-version"] = "2023-06-01"
    if key:
        if vendor == "openai":
            headers["Authorization"] = "Bearer " + key
        else:
            headers["x-api-key"] = key
    opener = build_opener(NoRedirect())
    start = time.monotonic()
    state, label, evidence = "unknown", "重定向待核实", "跳转目标未列入本次检测范围"
    for _ in range(4):
        req = Request(url, headers=headers)
        try:
            try:
                reply = opener.open(req, timeout=4)
            except HTTPError as exc:
                reply = exc
            with reply:
                status = reply.status
                if status in (301, 302, 303, 307, 308):
                    dest = urljoin(url, reply.headers.get("Location") or "")
                    dest_parts = urlsplit(dest)
                    if (kind == "api" or dest_parts.scheme != "https" or dest_parts.hostname not in spec["hosts"] or
                            dest_parts.port not in (None, 443) or dest_parts.username or dest_parts.password):
                        break
                    url = dest
                    if any(x in dest_parts.path.lower() for x in ("unsupported-country", "unavailable-in-region")):
                        state, label, evidence = "region", "服务提示地区受限", "官网跳转到地区限制页"
                        break
                    continue
                text = reply.read(262144).decode("utf8", "replace")
                state, label, evidence = classify(vendor, kind, status, url, reply.headers, text, bool(key))
                break
        except (OSError, HTTPException, ValueError):
            raise SourceError("本检测机未能从官方端点取得响应") from None
    parts = urlsplit(url)
    public_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return {"state": state, "label": label, "evidence": evidence, "status": status, "url": public_url,
            "ms": round((time.monotonic() - start) * 1000), "authenticated_request": bool(key)}


def measurements():
    jobs = {(vendor, kind): PLATFORM_POOL.submit(PLATFORM_CACHE.get, (vendor, kind), 180,
            lambda v=vendor, k=kind: probe(v, k)) for vendor in PLATFORMS for kind in ("web", "api")}
    providers = {}
    for (vendor, kind), future in jobs.items():
        observation = future.result()
        entry = providers.setdefault(vendor, {"name": PLATFORMS[vendor]["name"]})
        entry[kind] = {**observation.data, "checked_at": observation.checked_at} if observation.status == "ok" else {
            "state": "unavailable", "label": "未取得响应", "evidence": observation.detail,
            "checked_at": observation.checked_at, "status": None, "url": PLATFORMS[vendor][kind]}
    return {"vantage": "diagnostic_server", "checked_at": utcnow(), "providers": providers}
