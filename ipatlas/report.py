import ipaddress
import math
import re

from .platforms import region_policy
from .sources import SOURCES, collect, utcnow


def parse_address(value):
    value = value.strip()
    if not value or len(value) > 64 or "%" in value:
        raise ValueError("请输入单个 IPv4 或 IPv6 地址，不含网址、掩码或区域编号。")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("IP 地址格式有误。可输入 1.1.1.1 或 2606:4700:4700::1111。") from None
    return addr.ipv4_mapped if addr.version == 6 and addr.ipv4_mapped else addr


SPECIAL = [
    ("0.0.0.0/8", "本网络保留地址"), ("100.64.0.0/10", "运营商共享地址（CGNAT）"),
    ("192.0.2.0/24", "文档示例地址"), ("198.51.100.0/24", "文档示例地址"),
    ("203.0.113.0/24", "文档示例地址"), ("2001:db8::/32", "文档示例地址"),
    ("3fff::/20", "文档示例地址"), ("198.18.0.0/15", "基准测试地址"),
    ("fc00::/7", "IPv6 唯一本地地址"), ("10.0.0.0/8", "局域网私有地址"),
    ("172.16.0.0/12", "局域网私有地址"), ("192.168.0.0/16", "局域网私有地址"),
    ("fec0::/10", "弃用的站点本地地址"), ("64:ff9b:1::/48", "本地用途的地址转换前缀"),
]
SPECIAL = [(ipaddress.ip_network(cidr), label) for cidr, label in SPECIAL]


def address_scope(addr):
    if addr.is_unspecified:
        return "未指定地址"
    if addr.is_loopback:
        return "本机回环地址"
    if addr.is_multicast:
        return "组播地址"
    if addr.is_link_local:
        return "链路本地地址"
    for net, label in SPECIAL:
        if addr in net:
            return label
    return "公网地址" if addr.is_global else "特殊用途地址"


def country(value):
    if isinstance(value, str) and re.fullmatch("[A-Za-z]{2}", value):
        code = value.upper()
        if code not in {"ZZ", "XX", "EU", "AP"}:
            return code
    return None


def coord(value, limit):
    return value if type(value) in (int, float) and math.isfinite(value) and abs(value) <= limit else None


def votes(pairs):
    known = [(name, value) for name, value in pairs if type(value) is bool]
    values = {value for _, value in known}
    if len(values) == 2:
        state = "conflict"
    elif values:
        state = "hit" if True in values else "clear"
    else:
        state = "unknown"
    return state, known


def flag_signal(key, name, pairs):
    state, _ = votes(pairs)
    wording = {True: "命中", False: "未命中"}
    evidence = " · ".join(f"{SOURCES[source][0]} {wording[val] if type(val) is bool else '未知'}" for source, val in pairs)
    return {"id": key, "label": name, "group": "network", "state": state,
            "sources": [source for source, _ in pairs], "detail": evidence or "来源缺少可用标记"}


def reputation_signals(obs):
    rows = []
    for key, label, clear_text in [
        ("drop", "高风险网段", "本期 DROP 清单未收录覆盖该 IP 的网段"),
        ("blocklist", "近期攻击记录", "过去 48 小时的公开清单未收录该 IP"),
        ("abuse", "社区滥用举报", "近 90 天的社区举报为 0 条"),
    ]:
        source = obs[key]
        data = source.data
        hit = data.get("hit")
        detail = source.detail
        if source.status == "ok":
            if key == "abuse":
                hit = data["totalReports"] > 0
                detail = f"近 90 天共 {data['totalReports']} 条举报" if hit else clear_text
                if type(data.get("abuseConfidenceScore")) is int:
                    detail += f"，来源置信分 {data['abuseConfidenceScore']}/100"
            elif hit and key == "drop":
                detail = "命中 " + " · ".join(str(part) for part in data["match"] if part)
            else:
                detail = "过去 48 小时的攻击报告清单收录了该地址" if hit else clear_text
        state = ("hit" if hit else "clear") if type(hit) is bool else "unknown"
        rows.append({"id": key, "label": label, "group": "reputation", "state": state, "sources": [key],
                     "detail": detail, "as_of": data.get("as_of"), "credit": data.get("credit")})
    return rows


def assess_reputation(rows):
    known = [row for row in rows if row["state"] in ("hit", "clear")]
    hits = [row for row in known if row["state"] == "hit"]
    if any(row["id"] == "drop" for row in hits):
        grade, label = "alert", "命中高风险网段"
    elif hits:
        grade, label = "warn", "有滥用记录"
    elif len(known) >= 2:
        grade, label = "clear", "未见滥用记录"
    elif known:
        grade, label = "limited", "信誉证据有限"
    else:
        grade, label = "unknown", "暂无信誉结论"
    return {"grade": grade, "label": label, "checked": len(known), "total": len(rows), "hits": len(hits)}


def location_rows(ipq, pc):
    locations = []
    for source, geo, cc, city, region in [
        ("ipquery", ipq.get("location") or {}, "country_code", "city", "state"),
        ("proxycheck", pc.get("location") or {}, "country_code", "city_name", "region_name"),
    ]:
        if not isinstance(geo, dict):
            continue
        if geo.get(cc) or geo.get(city):
            locations.append({"source": source, "country": country(geo.get(cc)), "city": geo.get(city),
                              "region": geo.get(region), "timezone": geo.get("timezone"),
                              "latitude": coord(geo.get("latitude"), 90), "longitude": coord(geo.get("longitude"), 180)})
    return locations


def compare_countries(registered, located):
    reg = sorted({code for code in registered if code})
    geo = sorted({code for code in located if code})
    if len(reg) > 1 or len(geo) > 1:
        state, label = "conflict", "来源存在分歧"
    elif not reg or not geo:
        state, label = "unknown", "国家信息不足"
    elif reg == geo:
        state, label = "match", "登记与定位一致"
    else:
        state, label = "different", "登记与定位不同"
    return {"state": state, "label": label, "registered": reg, "located": geo}


NETWORK_TYPES = {"residential": "住宅接入", "hosting": "机房 / 托管", "business": "企业网络",
                 "wireless": "无线接入", "mobile": "移动网络", "education": "教育网络",
                 "government": "政府网络", "isp": "ISP 网络"}


def network_type(network, hosting, mobile):
    raw = str(network.get("type") or "").strip()
    kind = raw.lower()
    if hosting == "conflict" or (kind == "residential" and hosting == "hit") or (kind == "hosting" and hosting == "clear"):
        return "类型判断有分歧"
    if hosting == "hit" or kind == "hosting":
        return "机房 / 托管"
    if kind in NETWORK_TYPES:
        return NETWORK_TYPES[kind]
    if mobile is True:
        return "移动网络"
    return raw or "类型待确认"


def make_report(addr):
    scope = address_scope(addr)
    report = {"version": 1, "ip": str(addr), "family": f"IPv{addr.version}", "scope": scope,
              "public": scope == "公网地址", "checked_at": utcnow(), "sources": [], "signals": []}
    if not report["public"]:
        return report
    obs = collect(addr)
    ipq, pc = obs["ipquery"].data, obs["proxycheck"].data
    isp, network = ipq.get("isp") or {}, pc.get("network") or {}
    flags, detections = ipq.get("risk") or {}, pc.get("detections") or {}
    routing, registrations = obs["route"].data, obs["rir"].data.get("records", [])
    locations = location_rows(ipq, pc)
    comparison = compare_countries([country(r.get("country")) for r in registrations],
                                   [loc["country"] for loc in locations])
    signals = reputation_signals(obs)
    reputation = assess_reputation(signals)
    types = {}
    for key, label, first, second in [
        ("proxy", "公开代理", "is_proxy", "proxy"), ("vpn", "VPN 出口", "is_vpn", "vpn"),
        ("tor", "Tor 出口", "is_tor", "tor"), ("hosting", "机房 / 托管", "is_datacenter", "hosting"),
    ]:
        row = flag_signal(key, label, [("ipquery", flags.get(first)), ("proxycheck", detections.get(second))])
        signals.append(row)
        types[key] = row["state"]

    sources = []
    for key, (name, link) in SOURCES.items():
        source = obs[key]
        sources.append({"id": key, "name": name, "url": link, "status": source.status,
                        "detail": source.detail, "checked_at": source.checked_at,
                        "as_of": source.data.get("as_of") or (pc.get("last_updated") if key == "proxycheck" else None),
                        "credit": source.data.get("credit")})

    report.update({
        "checked_at": utcnow(), "sources": sources, "signals": signals, "reputation": reputation,
        "comparison": comparison, "locations": locations, "routing": routing, "registrations": registrations,
        "platform_regions": region_policy(comparison["located"]),
        "network": {"type": network_type(network, types["hosting"], flags.get("is_mobile")),
                    "type_reported": network.get("type"), "isp": isp.get("isp") or network.get("provider"),
                    "org": isp.get("org") or network.get("organisation"), "hostname": network.get("hostname"),
                    "reported_asn": isp.get("asn") or network.get("asn")},
        "abuse_statistics": obs["abuse"].data or None,
    })
    return report
