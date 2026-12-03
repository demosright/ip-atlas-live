import json
import unittest
from unittest.mock import patch

from ipatlas import platforms, routes
from server import application, local_application


class RouteEvidence(unittest.TestCase):
    def test_windows_and_unix_lines(self):
        trace = ("  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n"
                 "  2     *        *        *     Request timed out.\n"
                 "  3    10 ms    12 ms    14 ms  8.8.8.8\n")
        hops = routes.parse_native(trace)
        self.assertEqual([(h["kind"], h["ip"], h["rtt_ms"]) for h in hops],
                         [("private", None, None), ("silent", None, None), ("public", "8.8.8.8", 12)])
        self.assertTrue(hops[0]["below_one_ms"])
        v6 = routes.parse_native(" 1  2606:4700:4700::1111  12.345 ms\n")[0]
        self.assertEqual(v6["ip"], "2606:4700:4700::1111")

    def test_premium_evidence_only_from_intermediate_single_origin(self):
        row = routes.row_base("ct", "probe", "1.1.1.1", "test")
        row["hops"] = [routes.new_hop(i, ip) for i, ip in enumerate(
            ["8.8.8.8", "9.9.9.9", "4.2.2.2", "1.1.1.1"], 1)]
        for hop, asns in zip(row["hops"], [[9929], [4809], [9929, 58807], [58807]]):
            hop["asns"] = asns
        routes.summarize(row)
        self.assertEqual(row["markers"], [{"asn": 4809, "label": "电信 CN2", "hops": [2], "premium": True}])
        self.assertTrue(row["reached"])
        self.assertNotIn("GIA", row["line"])
        for asn in (9929, 58807):
            row["hops"][1]["asns"] = [asn]
            routes.summarize(row)
            self.assertTrue(row["markers"][0]["premium"])

    def test_missing_path_never_turns_into_an_ordinary_or_private_line(self):
        row = routes.row_base("cu", "probe", "8.8.8.8", "test")
        row["hops"] = [routes.new_hop(1, None), routes.new_hop(2, "10.0.0.1")]
        routes.summarize(row)
        self.assertFalse(row["reached"])
        self.assertEqual(row["line"], "骨干类型证据不足")
        row["hops"].append(routes.new_hop(3, "59.43.1.1"))
        routes.summarize(row)
        self.assertEqual(row["cn2_candidates"], [3])
        self.assertEqual(row["markers"], [])

    def test_probe_target_country_and_operator_are_verified(self):
        def entry(asn, country):
            return {"probe": {"country": country, "asn": asn, "city": "probe-city"},
                    "result": {"status": "finished", "hops": [{"resolvedAddress": "1.1.1.1", "timings": [{"rtt": 5}]}]}}
        data = {"type": "traceroute", "target": "1.1.1.1", "results": [entry(4134, "US"), entry(9808, "CN"), entry(123, "CN")]}
        rows = {r["carrier"]: r for r in routes.remote_rows("1.1.1.1", data)}
        self.assertEqual([rows[x]["status"] for x in ["ct", "cu", "cm"]], ["no_result", "no_result", "measured"])
        self.assertEqual(rows["cm"]["target"], "1.1.1.1")
        with self.assertRaises(routes.SourceError):
            routes.remote_rows("8.8.8.8", data)

    def test_return_has_its_own_fixed_destinations(self):
        with patch("ipatlas.routes.native_trace", side_effect=lambda code, ip: routes.row_base(code, "host", ip, "test")), \
             patch("ipatlas.routes.enrich"):
            result = routes.collect_routes("return", None)
        self.assertEqual(result["direction"], "return")
        self.assertEqual(result["vantage"], "diagnostic_server")
        self.assertEqual({r["target"] for r in result["rows"]}, {v[2] for v in routes.CARRIERS.values()})

    def test_transient_status_failure_reuses_same_public_measurement(self):
        sample = {"type": "traceroute", "target": "1.1.1.1", "status": "finished", "results": []}
        with patch("ipatlas.routes.gp_json", side_effect=[{"id": "test12345"}, routes.ProbeConnectionError("retry"), sample]) as fetch, \
             patch("ipatlas.routes.time.sleep"):
            rows = routes.forward("1.1.1.1", lambda **fields: None)
        self.assertEqual(len(rows), 3)
        self.assertEqual([c.args for c in fetch.call_args_list[1:]], [(routes.GP + "/test12345",)] * 2)

    def test_real_packaged_reference_has_three_traceable_measurements(self):
        from server import STATIC
        data = json.loads((STATIC / "route-example.json").read_text(encoding="utf8"))
        self.assertEqual(data["source"], "packaged_reference")
        self.assertEqual(data["target"], "1.1.1.1")
        self.assertEqual(set(x["carrier"] for x in data["rows"]), set(routes.CARRIERS))
        self.assertTrue(data["raw_url"].startswith("https://api.globalping.io/v1/measurements/"))
        self.assertTrue(all(r["hops"] and r["checked_at"] for r in data["rows"]))


class PlatformEvidence(unittest.TestCase):
    def classify(self, vendor, kind, status, body, **kwargs):
        return platforms.classify(vendor, kind, status, platforms.PLATFORMS[vendor][kind], {}, body, **kwargs)[0]

    def test_a_reachable_page_is_only_a_page(self):
        self.assertEqual(self.classify("openai", "web", 200, "<title>ChatGPT</title>"), "page")
        self.assertEqual(self.classify("claude", "web", 200, "<title>Just a moment...</title>"), "challenge")
        self.assertEqual(self.classify("claude", "web", 200, "<title>Maintenance</title>"), "unknown")
        self.assertEqual(self.classify("openai", "web", 200, "<title>ChatGPT Temporarily Unavailable</title>"), "unknown")
        self.assertEqual(self.classify("claude", "web", 403, "<h1>Forbidden</h1>"), "denied")

    def test_authentication_reachability_and_country_restrictions_are_distinct(self):
        err = '{"error":{"type":"authentication_error","message":"x-api-key header is required"}}'
        self.assertEqual(self.classify("claude", "api", 401, err), "auth_required")
        self.assertEqual(self.classify("claude", "api", 401, err, has_key=True), "invalid_key")
        self.assertEqual(self.classify("openai", "api", 401, '{"error":{"message":"Unknown request"}}'), "denied")
        self.assertEqual(self.classify("openai", "api", 403, '{"error":{"code":"unsupported_country_region_territory"}}'), "region")
        self.assertEqual(self.classify("openai", "api", 429, "{}"), "limited")
        self.assertEqual(self.classify("openai", "api", 200, '{"data":[]}', has_key=True), "authenticated")
        self.assertEqual(self.classify("openai", "api", 200, '{"data":[]}'), "unknown")

    def test_country_evidence_has_provenance_and_handles_disagreement(self):
        for vendor in ("openai", "claude"):
            self.assertEqual(platforms.region_policy(["US"])["providers"][vendor]["state"], "listed")
            self.assertEqual(platforms.region_policy(["CN", "JP"])["providers"][vendor]["state"], "unknown")
            self.assertEqual(platforms.region_policy(["CN"])["providers"][vendor]["state"], "not_listed")
            self.assertEqual(platforms.region_policy(["UA"])["providers"][vendor]["state"], "conditional")


class EndpointScope(unittest.TestCase):
    def request(self, path, query="", **params):
        status = []
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": path, "QUERY_STRING": query,
               "HTTP_X_IPATLAS_ACTION": "measure", **params}
        result = b"".join(application(env, lambda code, headers: status.append(code)))
        return int(status[0][:3]), json.loads(result)

    def test_active_routes_require_a_public_literal_and_intent(self):
        for ip in ("127.0.0.1", "192.168.0.1", "localhost", "224.0.0.1", "::1"):
            self.assertEqual(self.request("/api/routes/forward", "ip=" + ip)[0], 400)
        self.assertEqual(self.request("/api/routes/forward", "ip=1.1.1.1", HTTP_X_IPATLAS_ACTION="")[0], 403)
        self.assertEqual(self.request("/api/routes/return", "ip=1.1.1.1")[0], 400)
        self.assertEqual(self.request("/api/routes/local", "ip=1.1.1.1")[0], 403)

    def test_external_host_header_does_not_enable_local_console(self):
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/api/health", "REMOTE_ADDR": "127.0.0.1", "HTTP_HOST": "example.net"}
        out = json.loads(b"".join(local_application(env, lambda *_: None)))
        self.assertFalse(out["local_console"])


if __name__ == "__main__":
    unittest.main()
