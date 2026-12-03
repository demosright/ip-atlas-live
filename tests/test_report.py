import ipaddress
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from ipatlas import report, sources
from ipatlas.sources import Observation, ObservationCache, SourceError
from server import application


TEST_IP = ipaddress.ip_address("1.1.1.1")
UNAVAILABLE = Observation("unavailable", {}, "不可用", "2026-01-01T00:00:00Z")


def available(**data):
    return Observation("ok", data, "", "2026-01-01T00:00:00Z")


def observations(**overrides):
    return {**dict.fromkeys(sources.SOURCES, UNAVAILABLE), **overrides}


def report_with(**overrides):
    with patch("ipatlas.report.collect", return_value=observations(**overrides)):
        return report.make_report(TEST_IP)


class AddressTests(unittest.TestCase):
    def test_invalid_inputs(self):
        for value in ["", "8.8.8.8:53", "example.org", "https://1.1.1.1", "8.8.8.0/24", "fe80::1%4", "999.12.3.4"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                report.parse_address(value)

    def test_nonpublic_addresses_never_leave_service(self):
        with patch("ipatlas.report.collect", side_effect=AssertionError("external request")):
            for value in ["127.0.0.1", "10.12.0.1", "100.64.0.1", "239.1.2.3", "192.0.2.1", "::1",
                          "fd00::1", "::ffff:192.168.0.1", "fe80::1", "ff02::1", "3fff::1"]:
                with self.subTest(value=value):
                    data = report.make_report(report.parse_address(value))
                    self.assertFalse(data["public"])
                    self.assertEqual([], data["sources"])

    def test_ipv6_normalization(self):
        self.assertEqual(str(report.parse_address(" 2606:4700:4700:0000::1111 ")), "2606:4700:4700::1111")
        self.assertEqual(report.parse_address("::ffff:1.1.1.1"), TEST_IP)


class EvidenceTests(unittest.TestCase):
    def test_absence_is_not_a_clean_verdict(self):
        result = report_with()
        self.assertEqual(result["reputation"]["grade"], "unknown")
        self.assertTrue(all(s["state"] == "unknown" for s in result["signals"]))
        self.assertEqual(result["comparison"]["state"], "unknown")
        self.assertEqual(result["network"]["type"], "类型待确认")

    def test_passive_flags_are_separate_from_abuse(self):
        result = report_with(drop=available(hit=False), blocklist=available(hit=False),
                             ipquery=available(risk={"is_vpn": True, "is_datacenter": True}),
                             proxycheck=available(detections={"vpn": False, "hosting": True}))
        self.assertEqual(result["reputation"]["grade"], "clear")
        self.assertEqual(result["reputation"]["checked"], 2)
        self.assertEqual(result["network"]["type"], "机房 / 托管")
        self.assertEqual(next(s["state"] for s in result["signals"] if s["id"] == "vpn"), "conflict")

    def test_one_negative_is_limited_and_one_hit_survives_missing_sources(self):
        result = report_with(drop=available(hit=False))
        self.assertEqual(result["reputation"]["grade"], "limited")
        result = report_with(drop=available(hit=True, match=("1.1.1.0/24", "TEST")))
        self.assertEqual(result["reputation"]["grade"], "alert")
        self.assertIn("1.1.1.0/24", result["signals"][0]["detail"])

    def test_reports_with_zero_confidence_remain_reports(self):
        result = report_with(abuse=available(totalReports=1, abuseConfidenceScore=0))
        self.assertEqual(result["reputation"]["hits"], 1)
        self.assertIn("0/100", next(s["detail"] for s in result["signals"] if s["id"] == "abuse"))

    def test_country_comparisons_and_network_type(self):
        for reg, geo, label in [(["AU"], ["AU", "AU"], "match"), (["US"], ["AU"], "different"),
                                ([], ["US"], "unknown"), (["AU"], ["AU", "US"], "conflict"),
                                (["AU", "US"], ["US"], "conflict")]:
            self.assertEqual(report.compare_countries(reg, geo)["state"], label)
        self.assertEqual(report.network_type({}, "clear", False), "类型待确认")
        self.assertEqual(report.network_type({"type": "Residential"}, "clear", None), "住宅接入")
        self.assertEqual(report.network_type({"type": "Residential"}, "hit", None), "类型判断有分歧")

    def test_rir_only_uses_most_specific_covering_block(self):
        rows = [{"resource": "1.0.0.0/8", "country": "US"}, {"resource": "1.1.1.0/24", "country": "AU"},
                {"resource": "8.8.8.0/24", "country": "US"}]
        with patch("ipatlas.sources.ripe", return_value={"rirs": rows}):
            self.assertEqual(sources.registration(TEST_IP)["records"], [rows[1]])


class SourceTests(unittest.TestCase):
    def test_identity_and_malformed_fields_are_checked(self):
        for payload in [{"ip": "8.8.8.8"}, {"ip": "1.1.1.1", "risk": ["false"]}, {"ip": "1.1.1.1"}]:
            with patch("ipatlas.sources.get_json", return_value=payload), self.assertRaises(SourceError):
                sources.ipquery(TEST_IP)
        with patch("ipatlas.sources.get_json", return_value={"data": {"ipAddress": "8.8.8.8", "totalReports": 0}}), self.assertRaises(SourceError):
            sources.abuse(TEST_IP, "test")

    def test_damaged_feeds_cannot_return_a_negative(self):
        for body in [b"", b'{"cidr":"1.0.0.0/8"}\n', b'{"cidr":"1.0.0.0/8"}\n{"type":"metadata","records":2}\n']:
            with patch("ipatlas.sources.download", return_value=(body, {})), self.assertRaises(SourceError):
                sources.load_drop(4)
        with patch("ipatlas.sources.download", return_value=(b"1.1.1.1\n", {"Last-Modified": "Thu, 01 Jan 1970 00:00:00 GMT"})), self.assertRaises(SourceError):
            sources.load_blocklist()

    def test_duplicate_requests_share_a_single_retrieval(self):
        cache, ready, release, calls = ObservationCache(), Event(), Event(), []

        def fetch():
            calls.append(1)
            ready.set()
            release.wait(2)
            return {"value": 1}

        with ThreadPoolExecutor(max_workers=2) as workers:
            first = workers.submit(cache.get, "a", 10, fetch)
            self.assertTrue(ready.wait(1))
            second = workers.submit(cache.get, "a", 10, fetch)
            release.set()
            self.assertEqual(first.result(), second.result())
            self.assertEqual(first.result(), cache.get("a", 10, fetch))
        self.assertEqual(calls, [1])

    def test_provider_protocol_failure_yields_unknown_and_unblocks_callers(self):
        def fail():
            raise RuntimeError("adapter failure")

        cache = ObservationCache()
        with self.assertLogs("ipatlas.sources", level="WARNING"):
            source = cache.get("one", 10, fail)
        self.assertEqual(source.status, "unavailable")
        self.assertIs(source, cache.get("one", 10, fail))
        self.assertEqual(report_with(drop=source, blocklist=available(hit=False))["reputation"]["grade"], "limited")

    def test_report_http_validation_and_service_health(self):
        for path, query, expected in [
            ("/api/report", "ip=example.org", "400"), ("/api/report", "ip=1.1.1.1&ip=8.8.8.8", "400"),
            ("/api/report", "ip=10.0.0.1", "200"), ("/api/ping", "", "204"),
            ("/api/health", "", "200"), ("/.env", "", "404"),
        ]:
            status = []
            body = b"".join(application({"PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": "GET"},
                                        lambda code, hdr: status.append(code)))
            self.assertTrue(status[0].startswith(expected))
            if path == "/api/report" and expected == "200":
                self.assertFalse(json.loads(body)["public"])


if __name__ == "__main__":
    unittest.main()
