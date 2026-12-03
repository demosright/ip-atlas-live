import json
import unittest
from unittest.mock import patch

from ipatlas import live, safety
from server import live_report, local_application


class LiveProbeTests(unittest.TestCase):
    def test_country_snapshot_and_explicit_region_evidence(self):
        snapshot = {"snapshot_date": "test", "providers": {"openai": {"supported": ["United States", "Japan"]}}}
        self.assertEqual(live.region_result("openai", "United States", snapshot, "US")["status"], "pass")
        self.assertEqual(live.region_result("openai", "China", snapshot, "CN")["reason"], "region")
        self.assertEqual(live.region_result("openai", "Atlantis", snapshot, "XX")["status"], "unknown")

    def test_web_classification_does_not_call_timeout_an_ip_ban(self):
        with patch("ipatlas.live.http_get", return_value={"status": None, "body": "", "final_url": "https://chatgpt.com/",
                                                          "latency_ms": 8, "error": "timeout"}):
            result = live.web_check("https://chatgpt.com/")
        self.assertEqual(result["reason"], "connection")
        with patch("ipatlas.live.http_get", return_value={"status": 200, "body": "<title>Just a moment...</title>",
                                                          "final_url": "https://chatgpt.com/", "latency_ms": 8, "error": ""}):
            result = live.web_check("https://chatgpt.com/")
        self.assertEqual(result["reason"], "challenge")

    def test_automation_403_is_not_a_browser_or_ip_ban(self):
        response = {"status": 403, "body": "<h1>Forbidden</h1>", "final_url": "https://claude.ai/",
                    "latency_ms": 8, "error": ""}
        with patch("ipatlas.live.http_get", return_value=response):
            result = live.web_check("https://claude.ai/")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "automated_denied")
        self.assertIn("不能据此判断", result["message"])

    def test_grok_uses_official_endpoints_without_invented_country_list(self):
        service = next(item for item in live.SERVICES if item["id"] == "grok")
        self.assertEqual(service["web_url"], "https://grok.com/")
        self.assertEqual(service["api_url"], "https://api.x.ai/v1/models")
        self.assertEqual(service["trace_url"], "https://grok.com/cdn-cgi/trace")
        region = live.region_result("grok", "Japan", {}, "JP")
        self.assertEqual(region["status"], "unknown")
        self.assertEqual(region["reason"], "external_policy")
        response = {"status": 401, "body": '{"error":"No credentials presented."}',
                    "final_url": service["api_url"], "latency_ms": 8, "error": ""}
        with patch("ipatlas.live.http_get", return_value=response):
            api = live.api_check(service, "")
        self.assertEqual(api["status"], "pass")
        self.assertEqual(api["reason"], "auth_required")

    def test_anonymous_api_response_is_not_account_validation(self):
        service = live.SERVICES[0]
        response = {"status": 401, "body": '{"error":{"message":"Missing bearer"}}',
                    "final_url": service["api_url"], "latency_ms": 8, "error": ""}
        with patch("ipatlas.live.http_get", return_value=response):
            result = live.api_check(service, "")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["reason"], "auth_required")
        self.assertFalse(result["auth_attempted"])

    def test_secret_redaction(self):
        self.assertNotIn("sk-abcdefgh1234", live.redact("failed sk-abcdefgh1234"))
        self.assertNotIn("secret", live.redact("failed secret", {"openai": "secret"}))


class SafetyTests(unittest.TestCase):
    def base_live(self):
        return {"disclaimer": "test", "egress": {"status": "pass", "ip": "1.1.1.1"}, "services": [
            {"id": "openai", "short_name": "ChatGPT", "overall": "pass", "summary": "ok",
             "region": {"status": "pass"}, "web": {"status": "pass"}, "api": {"status": "pass"},
             "route": {"status": "pass"}, "timezone": {"status": "pass"}}]}

    def test_clean_evidence_is_not_an_antiban_guarantee(self):
        report = {"public": True, "reputation": {"grade": "clear"}, "signals": [], "comparison": {"state": "match"}}
        result = safety.assess(self.base_live(), report)
        self.assertEqual(result["level"], "pass")
        self.assertIn("不代表", result["summary"])

    def test_region_restriction_is_high_but_timeout_is_not(self):
        current = self.base_live()
        current["services"][0]["region"] = {"status": "fail", "reason": "region", "message": "地区受限"}
        result = safety.assess(current, None)
        self.assertEqual(result["level"], "high")
        current = self.base_live()
        current["services"][0].update(overall="fail", summary="连接失败")
        result = safety.assess(current, {"public": True, "reputation": {"grade": "clear"}, "signals": [],
                                         "comparison": {"state": "match"}})
        self.assertEqual(result["level"], "medium")
        self.assertNotEqual(result["level"], "high")

    def test_http_403_has_specific_headline_action_and_evidence_target(self):
        current = self.base_live()
        current["services"][0].update(overall="fail", summary="网页受限")
        current["services"][0]["web"] = {"status": "fail", "reason": "denied", "http_status": 403,
                                             "message": "网页访问被拒绝（HTTP 403）"}
        report = {"public": True, "reputation": {"grade": "clear"}, "signals": [], "comparison": {"state": "match"}}
        result = safety.assess(current, report)
        self.assertIn("HTTP 403", result["label"])
        self.assertEqual(result["actions"][0]["target"], "#service-openai")
        self.assertIn("打开官网", result["actions"][0]["detail"])
        self.assertEqual(result["primary_action"]["target"], "#action-service-openai-web")

    def test_automation_403_requires_browser_review_not_ip_remediation(self):
        current = self.base_live()
        current["services"][0].update(overall="warn", summary="自动化探测未确认")
        current["services"][0]["web"] = {"status": "unknown", "reason": "automated_denied", "http_status": 403,
                                             "message": "自动化请求收到 HTTP 403"}
        report = {"public": True, "reputation": {"grade": "clear"}, "signals": [], "comparison": {"state": "match"}}
        result = safety.assess(current, report)
        self.assertNotEqual(result["level"], "high")
        self.assertIn("自动化网页探测未确认", result["label"])
        self.assertEqual(result["factors"][0]["severity"], "review")
        self.assertEqual(result["services"][0]["label"], "需官网实测")
        self.assertIn("无需因此更换 IP", result["actions"][0]["detail"])

    def test_cloudflare_challenge_is_also_browser_review_not_a_ban(self):
        current = self.base_live()
        current["services"][0].update(overall="warn", summary="安全验证")
        current["services"][0]["web"] = {"status": "warn", "reason": "challenge", "http_status": 403,
                                             "message": "自动化请求收到安全验证"}
        result = safety.assess(current, {"public": True, "reputation": {"grade": "clear"}, "signals": [],
                                         "comparison": {"state": "match"}})
        self.assertEqual(result["factors"][0]["severity"], "review")
        self.assertEqual(result["services"][0]["label"], "需官网实测")
        self.assertIn("不是你的正常浏览器结果", result["actions"][0]["detail"])

    def test_hosting_and_timezone_are_explicitly_nonblocking_notices(self):
        current = self.base_live()
        current["services"][0]["timezone"] = {"status": "warn", "message": "UTC 偏移不同"}
        report = {"public": True, "reputation": {"grade": "clear"}, "comparison": {"state": "match"},
                  "signals": [{"id": "hosting", "group": "network", "state": "hit", "detail": "IPQuery 命中"}]}
        result = safety.assess(current, report)
        self.assertIn("环境提示", result["label"])
        hosting = next(item for item in result["actions"] if item["title"] == "检测到机房 / 托管")
        self.assertIn("不需要仅因此更换 IP", hosting["detail"])
        timezone = next(item for item in result["actions"] if "时区" in item["title"])
        self.assertIn("只是环境提示", timezone["detail"])

    def test_server_enriches_the_observed_egress(self):
        current = self.base_live()
        enriched = {"public": True, "ip": "1.1.1.1", "reputation": {"grade": "clear"}, "signals": [],
                    "comparison": {"state": "match"}}
        with patch("server.run_checks", return_value=current), patch("server.make_report", return_value=enriched) as make:
            result = live_report()
        self.assertEqual(make.call_args.args[0], live.ipaddress.ip_address("1.1.1.1"))
        self.assertEqual(result["ip_report"]["ip"], "1.1.1.1")

    def test_live_endpoint_requires_loopback_console(self):
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/api/live", "QUERY_STRING": "",
               "REMOTE_ADDR": "127.0.0.1", "HTTP_HOST": "example.net"}
        status = []
        local_application(env, lambda code, headers: status.append(code))
        self.assertTrue(status[0].startswith("403"))


if __name__ == "__main__":
    unittest.main()
