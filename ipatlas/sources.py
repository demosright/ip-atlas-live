"""Fixed HTTPS sources. Each observation keeps its own retrieval time and status."""

import ipaddress
import json
import logging
import os
import socket
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from threading import BoundedSemaphore, Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class SourceError(Exception):
    """A short explanation that is safe to show in the public report."""


@dataclass(frozen=True)
class Observation:
    status: str
    data: dict
    detail: str
    checked_at: str


class ObservationCache:
    """Bounded in-memory cache. Concurrent callers share one upstream retrieval."""

    def __init__(self, capacity=1024):
        self.capacity = capacity
        self.items = OrderedDict()
        self.pending = {}
        self.lock = Lock()

    def get(self, key, ttl, load):
        with self.lock:
            cached = self.items.get(key)
            if cached and cached[0] > time.monotonic():
                self.items.move_to_end(key)
                return cached[1]
            pending = self.pending.get(key)
            owner = pending is None
            if owner:
                pending = self.pending[key] = Future()
        if not owner:
            return pending.result()
        try:
            result = Observation("ok", load(), "", utcnow())
        except SourceError as exc:
            result = Observation("unavailable", {}, str(exc), utcnow())
        except (ValueError, KeyError, TypeError, AttributeError, UnicodeError, OverflowError, IndexError, OSError):
            result = Observation("unavailable", {}, "上游响应无法验证", utcnow())
        except Exception as exc:
            logging.getLogger(__name__).warning("Source adapter failed (%s)", type(exc).__name__)
            result = Observation("unavailable", {}, "该数据源未能完成本次查询", utcnow())
        with self.lock:
            self.items[key] = (time.monotonic() + (ttl if result.status == "ok" else 45), result)
            self.items.move_to_end(key)
            if len(self.items) > self.capacity:
                self.items.popitem(last=False)
            self.pending.pop(key)
            pending.set_result(result)
        return result


CACHE = ObservationCache()
FEEDS = ObservationCache(4)
POOL = ThreadPoolExecutor(max_workers=20, thread_name_prefix="source")
RIPE_SLOTS = BoundedSemaphore(6)
SOURCES = {
    "ipquery": ("IPQuery", "https://ipquery.io/sources"),
    "proxycheck": ("proxycheck.io", "https://proxycheck.io/api/"),
    "route": ("RIPEstat · BGP", "https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview"),
    "rir": ("RIPEstat · RIR", "https://stat.ripe.net/docs/data-api/api-endpoints/rir"),
    "drop": ("Spamhaus DROP", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"),
    "blocklist": ("blocklist.de", "https://www.blocklist.de/en/export.html"),
    "abuse": ("AbuseIPDB", "https://docs.abuseipdb.com/#check-endpoint"),
}


def download(url, headers=None, limit=1_048_576):
    request = Request(url, headers={"User-Agent": "IPAtlas/1.0", "Accept-Encoding": "identity", **(headers or {})})
    # Retry transient connection failures once; a denied request must not consume another quota unit.
    for attempt in (1, 2):
        try:
            with urlopen(request, timeout=4) as response:
                body = response.read(limit + 1)
                if len(body) > limit:
                    raise SourceError("上游响应超过大小限制")
                return body, response.headers
        except HTTPError as exc:
            message = {401: "上游未接受密钥", 403: "上游拒绝访问", 429: "上游额度或频率受限"}
            raise SourceError(message.get(exc.code, f"上游返回 HTTP {exc.code}")) from None
        except (URLError, OSError, HTTPException) as exc:
            if attempt == 2:
                cause = getattr(exc, "reason", exc)
                label = "连接上游超时" if isinstance(cause, (TimeoutError, socket.timeout)) else "无法连接上游"
                raise SourceError(label) from None
            time.sleep(0.15)


def get_json(url, headers=None):
    body, _ = download(url, {"Accept": "application/json", **(headers or {})})
    result = json.loads(body)
    if not isinstance(result, dict):
        raise SourceError("上游响应格式异常")
    return result


def same_ip(value, addr):
    try:
        return isinstance(value, str) and ipaddress.ip_address(value) == addr
    except ValueError:
        return False


def validate_sections(data, names):
    sections = [data.get(name) for name in names]
    if not any(isinstance(section, dict) and section for section in sections):
        raise SourceError("上游缺少可核对的检测字段")
    if any(section is not None and not isinstance(section, dict) for section in sections):
        raise SourceError("上游检测字段格式异常")
    return data


def ipquery(addr):
    result = get_json(f"https://api.ipquery.io/{addr}")
    if not same_ip(result.get("ip"), addr):
        raise SourceError("上游未返回所查地址")
    return validate_sections(result, ("location", "isp", "risk"))


def proxycheck(addr):
    key = os.getenv("PROXYCHECK_KEY", "").strip()
    query = "?" + urlencode({"key": key}) if key else ""
    result = get_json(f"https://proxycheck.io/v3/{addr}{query}")
    if result.get("status") not in {"ok", "warning"}:
        raise SourceError("上游未完成检测，请检查额度或服务状态")
    for ip, data in result.items():
        if same_ip(ip, addr) and isinstance(data, dict):
            return validate_sections(data, ("location", "network", "detections"))
    raise SourceError("上游未返回所查地址")


def ripe(endpoint, addr, **params):
    query = urlencode({"resource": str(addr), **params})
    with RIPE_SLOTS:
        result = get_json(f"https://stat.ripe.net/data/{endpoint}/data.json?{query}")
    if result.get("status") != "ok" or not isinstance(result.get("data"), dict):
        raise SourceError("RIPEstat 未返回有效数据")
    return result["data"]


def covering_network(cidr, addr):
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return network if addr in network else None
    except (ValueError, TypeError):
        return None


def route(addr):
    overview = ripe("prefix-overview", addr)
    net = covering_network(overview.get("resource"), addr)
    if not net or not isinstance(overview.get("announced"), bool):
        raise SourceError("未获得可核对的 BGP 记录")
    origins = [row for row in (overview.get("asns") or []) if isinstance(row, dict) and str(row.get("asn", "")).isdigit()]
    return {"announced": overview["announced"], "prefix": str(net), "origins": origins,
            "as_of": overview.get("query_time")}


def registration(addr):
    records = ripe("rir", addr, lod=2)
    candidates = []
    for row in records.get("rirs", []):
        network = covering_network(row.get("resource"), addr)
        if network:
            candidates.append((network.prefixlen, row))
    if not candidates:
        raise SourceError("缺少覆盖该地址的注册记录")
    specificity = max(length for length, _ in candidates)
    rows = [row for length, row in candidates if length == specificity]
    return {"records": rows, "as_of": records.get("latest")}


def abuse(addr, key):
    data = get_json("https://api.abuseipdb.com/api/v2/check?" + urlencode(
        {"ipAddress": str(addr), "maxAgeInDays": 90}), {"Key": key}).get("data", {})
    if not same_ip(data.get("ipAddress"), addr) or type(data.get("totalReports")) is not int or data["totalReports"] < 0:
        raise SourceError("上游缺少该地址的有效举报统计")
    return {k: data.get(k) for k in ("totalReports", "abuseConfidenceScore", "lastReportedAt", "numDistinctUsers")}


def load_drop(version):
    body, _ = download(f"https://www.spamhaus.org/drop/drop_v{version}.json", limit=4_194_304)
    records, metadata = [], {}
    for line in body.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if item.get("type") == "metadata":
            metadata = item
        else:
            net = ipaddress.ip_network(item["cidr"])
            if net.version != version:
                raise SourceError("清单地址协议不一致")
            records.append((net, item.get("sblid")))
    if not records or metadata.get("records") != len(records) or not metadata.get("copyright"):
        raise SourceError("清单内容不完整，无法判断")
    stamp = datetime.fromtimestamp(metadata["timestamp"], timezone.utc)
    if (datetime.now(timezone.utc) - stamp).total_seconds() > 14 * 86400:
        raise SourceError("清单版本已超过 14 天")
    return {"networks": records, "as_of": stamp.isoformat(), "credit": metadata["copyright"]}


def load_blocklist():
    body, headers = download("https://lists.blocklist.de/lists/all.txt", limit=8_388_608)
    addresses = {ipaddress.ip_address(line.strip().decode("ascii")) for line in body.splitlines() if line.strip()}
    if not addresses:
        raise SourceError("清单为空，无法判断")
    modified = headers.get("Last-Modified")
    if not modified:
        raise SourceError("缺少清单更新时间")
    stamp = parsedate_to_datetime(modified)
    if (datetime.now(timezone.utc) - stamp).total_seconds() > 86400:
        raise SourceError("近期报告清单已超过 24 小时未更新")
    return {"addresses": addresses, "as_of": stamp.isoformat()}


def check_feed(addr, kind):
    if kind == "drop":
        obs = FEEDS.get(("drop", addr.version), 12 * 3600, lambda: load_drop(addr.version))
    else:
        obs = FEEDS.get("blocklist", 30 * 60, load_blocklist)
    if obs.status != "ok":
        return obs
    if kind == "drop":
        match = next(((str(net), sbl) for net, sbl in obs.data["networks"] if addr in net), None)
        data = {"hit": bool(match), "match": match, "as_of": obs.data["as_of"], "credit": obs.data["credit"]}
    else:
        data = {"hit": addr in obs.data["addresses"], "as_of": obs.data["as_of"]}
    return Observation("ok", data, "", obs.checked_at)


def collect(addr):
    loaders = {"ipquery": ipquery, "proxycheck": proxycheck, "route": route, "rir": registration}
    key = os.getenv("ABUSEIPDB_KEY", "").strip()
    if key:
        loaders["abuse"] = lambda ip: abuse(ip, key)
    jobs = {name: POOL.submit(CACHE.get, (name, str(addr)), 3600 if name in {"rir", "route"} else 600,
                              lambda func=func: func(addr)) for name, func in loaders.items()}
    for name in ("drop", "blocklist"):
        jobs[name] = POOL.submit(check_feed, addr, name)
    observations = {name: job.result() for name, job in jobs.items()}
    if not key:
        observations["abuse"] = Observation("not_configured", {}, "未配置 ABUSEIPDB_KEY", "")
    return observations
