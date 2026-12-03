"""Three-carrier path observations. Endpoints, vantage points and directions stay explicit."""

import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from statistics import median
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .report import address_scope, parse_address
from .sources import ObservationCache, SourceError, covering_network, ripe, utcnow


# Forward ASN selects the source of the measurement. Return IPs are representative Beijing endpoints.
CARRIERS = {
    "ct": ("中国电信", 4134, "219.141.136.10"),
    "cu": ("中国联通", 4837, "202.106.0.20"),
    "cm": ("中国移动", 9808, "211.136.28.231"),
}
NETWORKS = {4134: "电信 163", 4809: "电信 CN2", 4837: "联通 169", 9929: "联通 9929",
            10099: "联通国际", 9808: "移动 CMNET", 58453: "移动 CMI", 58807: "移动 CMIN2"}
PREMIUM = {4809, 9929, 58807}
GP = "https://api.globalping.io/v1/measurements"
VANTAGES = {"forward": "mainland_carrier_probes", "return": "diagnostic_server", "local": "local_console"}
ASN_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix="hop-asn")
NATIVE_POOL = ThreadPoolExecutor(max_workers=3, thread_name_prefix="trace")
ASN_CACHE = ObservationCache(4096)
JOB_POOL = ThreadPoolExecutor(max_workers=3, thread_name_prefix="route-job")
JOBS = {}
JOB_LOCK = threading.Lock()


def public_address(value):
    addr = parse_address(value)
    if address_scope(addr) != "公网地址" or (addr.version == 6 and addr.is_reserved):
        raise ValueError("线路追踪需要单个可路由的公网 IP。")
    return addr


def new_hop(number, raw, rtt=None, below_one=False):
    try:
        addr = parse_address(str(raw))
        kind = "public" if address_scope(addr) == "公网地址" else "private"
    except ValueError:
        addr, kind = None, "silent"
    return {"hop": number, "ip": str(addr) if kind == "public" else None, "kind": kind,
            "rtt_ms": rtt, "below_one_ms": below_one, "asns": []}


def parse_native(text):
    hops = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d{1,2})\s+(.+)$", line)
        if not match:
            continue
        number, tail = int(match[1]), match[2]
        if not 1 <= number <= 40 or (hops and number <= hops[-1]["hop"]):
            continue
        ip = None
        for token in tail.split():
            token = token.strip("()[],")
            if "." not in token and ":" not in token:
                continue
            try:
                ip = str(ipaddress.ip_address(token))
                break
            except ValueError:
                continue
        timings = re.findall(r"(<\s*)?(\d+(?:[.,]\d+)?)\s*ms\b", tail, re.I)
        # A <1 ms observation is censored; store the bound, never invent a numeric latency.
        numbers = [float(value.replace(",", ".")) for lt, value in timings if not lt]
        hops.append(new_hop(number, ip, round(median(numbers), 2) if numbers else None,
                            bool(timings and not numbers)))
    return hops


def hop_origin(ip):
    addr = ipaddress.ip_address(ip)
    data = ripe("network-info", addr)
    if not covering_network(data.get("prefix"), addr):
        return {"asns": []}
    asns = sorted({int(x) for x in (data.get("asns") or []) if str(x).isdigit() and 0 < int(x) < 2**32})
    return {"asns": asns}


def enrich(rows):
    addresses = {hop["ip"] for row in rows for hop in row["hops"] if hop["ip"]}
    futures = {ASN_POOL.submit(ASN_CACHE.get, ip, 21600, lambda value=ip: hop_origin(value)): ip for ip in addresses}
    done, pending = wait(futures, timeout=28)
    mapping = {futures[f]: f.result().data.get("asns", []) for f in done if not f.cancelled()}
    for future in pending:
        future.cancel()
    for row in rows:
        for hop in row["hops"]:
            hop["asns"] = mapping.get(hop["ip"], [])
        summarize(row)


def summarize(row):
    hops, target = row["hops"], row["target"]
    row["reached"] = any(hop["ip"] == target for hop in hops)
    row["public_hops"] = sum(hop["kind"] == "public" for hop in hops)
    row["mapped_hops"] = sum(bool(hop["asns"]) for hop in hops)
    observed = {}
    candidates = []
    for hop in hops:
        if hop["hop"] <= 1 or not hop["ip"] or hop["ip"] == target:
            continue
        values = hop.get("asns", [])
        if len(values) == 1 and values[0] in NETWORKS:
            observed.setdefault(values[0], []).append(hop["hop"])
        if hop["ip"].startswith("59.43.") and values != [4809]:
            candidates.append(hop["hop"])
    row["markers"] = [{"asn": asn, "label": NETWORKS[asn], "hops": positions, "premium": asn in PREMIUM}
                      for asn, positions in observed.items()]
    row["cn2_candidates"] = candidates
    names = [NETWORKS[a] for a in observed if a in PREMIUM]
    if names:
        row["line"] = "观测到 " + "、".join(names)
    elif candidates:
        row["line"] = "有 CN2 网段线索，待核实"
    elif observed:
        row["line"] = "观测到 " + "、".join(NETWORKS[a] for a in observed)
    else:
        row["line"] = "骨干类型证据不足"


def row_base(carrier, origin, target, method):
    return {"carrier": carrier, "origin": origin, "target": target, "method": method, "hops": [],
            "status": "no_result", "detail": "", "checked_at": utcnow()}


def native_trace(carrier, target):
    win = os.name == "nt"
    row = row_base(carrier, "运行 IP Atlas 的机器", target, "系统 tracert · ICMP" if win else "系统 traceroute · UDP")
    executable = shutil.which("tracert" if win else "traceroute")
    if not executable:
        row["detail"] = "缺少 traceroute。Debian / Ubuntu 可安装 traceroute 后重测。"
        return row
    family = "-6" if ":" in target else "-4"
    if win:
        args = [executable, family, "-d", "-w", "450", "-h", "28", target]
    else:
        if family == "-6" and shutil.which("traceroute6"):
            executable = shutil.which("traceroute6")
        args = [executable, "-n", "-q", "1", "-w", "1", "-m", "28", target]
        if family == "-6" and not executable.endswith("traceroute6"):
            args.insert(1, "-6")
    try:
        proc = subprocess.run(args, capture_output=True, timeout=48, check=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        output = proc.stdout or b""
        if proc.returncode:
            row["detail"] = "系统命令未正常完成，当前网络或运行权限可能限制路由追踪。"
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
        row["detail"] = "达到采样时限，已保留返回的跳点。"
    except OSError:
        row["detail"] = "当前环境无法启动系统路由追踪。"
        return row
    row["hops"] = parse_native(output.decode("ascii", "replace"))
    row["status"] = "measured" if row["hops"] else "no_result"
    if not row["detail"] and not any(h["kind"] == "public" for h in row["hops"]):
        row["detail"] = "未取得公网跳点，可能受到 NAT、隧道或 ICMP 过滤影响。"
    return row


class ProbeConnectionError(SourceError):
    """The measurement may still exist when a status request fails temporarily."""


def gp_json(url, payload=None):
    headers = {"Accept": "application/json", "User-Agent": "IPAtlas/1.1"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=json.dumps(payload).encode() if payload is not None else None, headers=headers)
    try:
        with urlopen(req, timeout=7) as response:
            raw = response.read(1_048_577)
    except HTTPError as exc:
        if exc.code >= 500:
            raise ProbeConnectionError(f"Globalping 暂时返回 HTTP {exc.code}") from None
        msg = {422: "当前没有满足所选网络条件的探针", 429: "Globalping 探针额度或频率受限",
               403: "Globalping 拒绝本次测量", 400: "Globalping 未接受本次目标或探针条件"}
        raise SourceError(msg.get(exc.code, f"Globalping 返回 HTTP {exc.code}")) from None
    except OSError:
        raise ProbeConnectionError("无法连接 Globalping 探针服务") from None
    if len(raw) > 1_048_576:
        raise SourceError("探针响应超过大小限制")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise SourceError("探针响应格式异常")
    return data


def remote_rows(target, measurement):
    rows = {code: row_base(code, "中国大陆 · " + name, target, "Globalping ICMP") for code, (name, _, _) in CARRIERS.items()}
    for row in rows.values():
        row["detail"] = "本次未取得该运营商探针结果"
    if measurement.get("type") != "traceroute" or parse_address(str(measurement.get("target"))) != parse_address(target):
        raise SourceError("探针返回的目标与查询 IP 不符")
    by_asn = {asn: code for code, (_, asn, _) in CARRIERS.items()}
    for entry in measurement.get("results", []):
        probe = entry.get("probe") or {}
        code = by_asn.get(probe.get("asn"))
        if probe.get("country") != "CN" or not code:
            continue
        result = entry.get("result") or {}
        row = rows[code]
        row["origin"] = f"中国大陆 · {probe.get('city') or '城市未知'} · AS{probe['asn']}"
        if result.get("status") != "finished" and not result.get("hops"):
            row["detail"] = "探针测量失败或尚未完成"
            continue
        row["hops"] = []
        for n, hop in enumerate((result.get("hops") or [])[:40], 1):
            timings = [t["rtt"] for t in hop.get("timings", []) if type(t.get("rtt")) in (int, float) and 0 <= t["rtt"] <= 100000]
            row["hops"].append(new_hop(n, hop.get("resolvedAddress"), round(median(timings), 2) if timings else None))
        row["status"] = "measured" if row["hops"] else "no_result"
        row["detail"] = "" if row["hops"] else "探针未返回逐跳记录"
        if result.get("status") != "finished" and row["hops"]:
            row["detail"] = "探针未正常完成，保留了已返回的跳点。"
        row["checked_at"] = measurement.get("updatedAt") or utcnow()
    return list(rows.values())


def forward(target, update):
    payload = {"type": "traceroute", "target": target, "measurementOptions": {"protocol": "ICMP"},
               "locations": [{"country": "CN", "asn": asn, "limit": 1} for _, asn, _ in CARRIERS.values()]}
    ticket = gp_json(GP, payload).get("id")
    if not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", ticket):
        raise SourceError("未取得有效探针测量编号")
    update(stage="国内探针正在采集逐跳记录", measurement_url="https://globalping.io?measurement=" + ticket,
           raw_url=GP + "/" + ticket)
    until = time.monotonic() + 85
    while time.monotonic() < until:
        time.sleep(3)
        try:
            measurement = gp_json(GP + "/" + ticket)
        except ProbeConnectionError:
            update(stage="探针状态暂不可读，正在重试已有测量")
            continue
        if measurement.get("status") == "finished":
            return remote_rows(target, measurement)
        if measurement.get("status") not in {"in-progress", "in_progress"}:
            raise SourceError("Globalping 未能完成本次测量")
    raise SourceError("国内探针尚未完成，可打开原始测量查看后续结果")


def collect_routes(direction, target, update=lambda **kwargs: None):
    result = {"schema": "ipatlas-route-v1", "direction": direction, "vantage": VANTAGES[direction],
              "target": target, "checked_at": utcnow()}

    def publish(**fields):
        result.update(fields)
        update(**fields)

    if direction == "forward":
        rows = forward(target, publish)
    elif direction == "return":
        publish(stage="检测机正在向三个运营商节点追踪 IPv4 路径")
        futures = [NATIVE_POOL.submit(native_trace, code, ip) for code, (_, _, ip) in CARRIERS.items()]
        rows = [future.result() for future in futures]
    elif direction == "local":
        rows = [native_trace("local", target)]
    else:
        raise ValueError("未知的测量方向")
    publish(stage="正在核对公网跳点所属 ASN")
    enrich(rows)
    result.update(rows=rows, checked_at=utcnow(), stage="测量结束")
    return result


def run_job(job_id, direction, target):
    def update(**fields):
        with JOB_LOCK:
            JOBS[job_id].update(fields)
    try:
        result = collect_routes(direction, target, update)
        update(**result, status="done", finished=time.monotonic())
    except (SourceError, ValueError) as exc:
        update(status="error", stage=str(exc) if isinstance(exc, SourceError) else "测量数据格式异常",
               finished=time.monotonic())
    except Exception:
        update(status="error", stage="测量未完成，请重新测量或检查网络环境", finished=time.monotonic())


def start_job(direction, target):
    now = time.monotonic()
    with JOB_LOCK:
        for key, job in list(JOBS.items()):
            ttl = 45 if job["status"] == "error" else 600
            if job.get("finished") and job["finished"] + ttl < now:
                del JOBS[key]
            elif job["direction"] == direction and job["target"] == target:
                return key
        if sum(job["status"] == "running" for job in JOBS.values()) >= 3 or len(JOBS) >= 100:
            raise SourceError("检测机正在处理其他测量，请稍后重试")
        token = secrets.token_urlsafe(18)
        JOBS[token] = {"id": token, "schema": "ipatlas-route-v1", "direction": direction, "target": target,
                       "vantage": VANTAGES[direction], "status": "running", "stage": "正在启动测量",
                       "checked_at": utcnow(), "rows": []}
        JOB_POOL.submit(run_job, token, direction, target)
        return token


def read_job(token):
    with JOB_LOCK:
        job = JOBS.get(token)
        return {key: value for key, value in job.items() if key != "finished"} if job else None
