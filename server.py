"""Local launcher and WSGI entry point for IP Atlas."""

import argparse
import json
import os
import socket
import sys
import time
import webbrowser
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from socketserver import ThreadingMixIn
from threading import BoundedSemaphore, Lock, Timer
from urllib.parse import parse_qs
from urllib.request import ProxyHandler, build_opener
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from ipatlas.live import run_checks
from ipatlas.report import make_report, parse_address
from ipatlas.platforms import measurements as platform_measurements
from ipatlas.routes import collect_routes, public_address, read_job, start_job
from ipatlas.safety import assess
from ipatlas.sources import SourceError


STATIC = Path(__file__).resolve().parent / "web"
VERSION = "2.0"
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/diagnostics.js": ("diagnostics.js", "text/javascript; charset=utf-8"),
    "/route-example.json": ("route-example.json", "application/json; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/world.png": ("world.png", "image/png"),
    "/icons.svg": ("icons.svg", "image/svg+xml"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "
     "img-src 'self' data:; connect-src 'self' https://api64.ipify.org https://api.ipify.org "
     "https://api6.ipify.org https://speed.cloudflare.com https://chatgpt.com https://claude.ai "
     "https://auth.openai.com https://claude.com https://www.claude.com https://www.anthropic.com "
     "https://aistudio.google.com https://grok.com; object-src 'none'; "
     "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
]
ACTIVE = BoundedSemaphore(5)
LIVE_ACTIVE = BoundedSemaphore(2)
RATE_LOCK = Lock()
REQUESTS = OrderedDict()
GLOBAL_REQUESTS = deque()


def within_limit(peer):
    now = time.monotonic()
    with RATE_LOCK:
        for history in (GLOBAL_REQUESTS, REQUESTS.setdefault(peer, deque())):
            while history and history[0] <= now - 60:
                history.popleft()
        history = REQUESTS[peer]
        REQUESTS.move_to_end(peer)
        if len(REQUESTS) > 4096:
            REQUESTS.popitem(last=False)
        if len(history) >= 30 or len(GLOBAL_REQUESTS) >= 90:
            return False
        history.append(now)
        GLOBAL_REQUESTS.append(now)
        return True


def respond(start, status, payload, mime="application/json; charset=utf-8", extra=()):
    body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
    start(status, [("Content-Type", mime), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                   *SECURITY_HEADERS, *extra])
    return [body]


def live_report():
    """Collect the actual server egress, then enrich that exact address."""
    live = run_checks()
    ip_report = None
    ip = (live.get("egress") or {}).get("ip")
    if ip:
        try:
            candidate = make_report(parse_address(ip))
            if candidate.get("public"):
                ip_report = candidate
        except (ValueError, OSError):
            ip_report = None
    return {"live": live, "ip_report": ip_report, "safety": assess(live, ip_report)}


def application(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    method = environ.get("REQUEST_METHOD")
    if method == "POST" and path in ("/api/routes/forward", "/api/routes/return", "/api/routes/local"):
        if environ.get("HTTP_X_IPATLAS_ACTION") != "measure" or environ.get("HTTP_SEC_FETCH_SITE") == "cross-site":
            return respond(start_response, "403 Forbidden", {"error": "请使用本站线路测量按钮。"})
        direction = path.rsplit("/", 1)[-1]
        if direction == "local" and not environ.get("ipatlas.local_console"):
            return respond(start_response, "403 Forbidden", {"error": "本机去程仅在回环地址的本地控制台提供。"})
        try:
            query = environ.get("QUERY_STRING", "")
            if len(query) > 256:
                raise ValueError("查询参数过长。")
            params = parse_qs(query, keep_blank_values=True)
            if direction == "return":
                if params:
                    raise ValueError("回程的三个运营商目标已固定。")
                target = None
            else:
                if set(params) != {"ip"} or len(params["ip"]) != 1:
                    raise ValueError("请输入单个公网 IP。")
                target = str(public_address(params["ip"][0]))
            if not within_limit(environ.get("REMOTE_ADDR", "local")):
                return respond(start_response, "429 Too Many Requests", {"error": "测量较频繁，请稍后重试。"})
            token = start_job(direction, target)
            return respond(start_response, "202 Accepted", read_job(token))
        except ValueError as exc:
            return respond(start_response, "400 Bad Request", {"error": str(exc)})
        except SourceError as exc:
            return respond(start_response, "503 Service Unavailable", {"error": str(exc)})
    if method != "GET":
        return respond(start_response, "405 Method Not Allowed", {"error": "请使用 GET 请求。"}, extra=[("Allow", "GET")])
    if path in ASSETS:
        filename, mime = ASSETS[path]
        return respond(start_response, "200 OK", (STATIC / filename).read_bytes(), mime)
    if path == "/api/ping":
        return respond(start_response, "204 No Content", b"", "text/plain")
    if path == "/api/health":
        return respond(start_response, "200 OK", {"status": "ok", "service": "IP Atlas", "version": VERSION,
                       "local_console": bool(environ.get("ipatlas.local_console"))})
    if path == "/api/platforms":
        if environ.get("HTTP_SEC_FETCH_SITE") == "cross-site":
            return respond(start_response, "403 Forbidden", {"error": "请从本站发起平台检测。"})
        return respond(start_response, "200 OK", platform_measurements())
    if path == "/api/live":
        if not environ.get("ipatlas.local_console"):
            return respond(start_response, "403 Forbidden", {"error": "本机实时检测仅在本机回环控制台提供。"})
        if environ.get("HTTP_SEC_FETCH_SITE") == "cross-site":
            return respond(start_response, "403 Forbidden", {"error": "请从本站发起实时检测。"})
        if environ.get("QUERY_STRING"):
            return respond(start_response, "400 Bad Request", {"error": "实时检测不接受查询参数。"})
        if not within_limit(environ.get("REMOTE_ADDR", "local")):
            return respond(start_response, "429 Too Many Requests", {"error": "检测较频繁，请稍后重试。"},
                           extra=[("Retry-After", "60")])
        if not LIVE_ACTIVE.acquire(blocking=False):
            return respond(start_response, "503 Service Unavailable", {"error": "已有实时检测正在进行，请稍后重试。"},
                           extra=[("Retry-After", "3")])
        try:
            return respond(start_response, "200 OK", live_report())
        except Exception as exc:
            print(f"IP Atlas Live: report generation failed ({type(exc).__name__}).", file=sys.stderr)
            return respond(start_response, "500 Internal Server Error", {"error": "实时检测未完成，请稍后重试。"})
        finally:
            LIVE_ACTIVE.release()
    if path == "/api/routes/job":
        query = environ.get("QUERY_STRING", "")
        token = parse_qs(query).get("id", [""])[0] if len(query) < 100 else ""
        data = read_job(token)
        return respond(start_response, "200 OK", data) if data else respond(
            start_response, "404 Not Found", {"error": "测量编号不存在或已过期，请重新测量。"})
    if path != "/api/report":
        return respond(start_response, "404 Not Found", {"error": "没有这个页面或接口。"})
    if environ.get("HTTP_SEC_FETCH_SITE") == "cross-site":
        return respond(start_response, "403 Forbidden", {"error": "请从本站发起检测。"})
    query = environ.get("QUERY_STRING", "")
    try:
        if len(query) > 256:
            raise ValueError("查询参数过长。")
        values = parse_qs(query, keep_blank_values=True).get("ip", [])
        if len(values) != 1:
            raise ValueError("请提供一个 IP 地址。")
        addr = parse_address(values[0])
    except ValueError as exc:
        return respond(start_response, "400 Bad Request", {"error": str(exc)})
    if not within_limit(environ.get("REMOTE_ADDR", "local")):
        return respond(start_response, "429 Too Many Requests", {"error": "查询较频繁，请在一分钟后重试。"},
                       extra=[("Retry-After", "60")])
    if not ACTIVE.acquire(blocking=False):
        return respond(start_response, "503 Service Unavailable", {"error": "当前检测较多，请稍后重试。"},
                       extra=[("Retry-After", "3")])
    try:
        return respond(start_response, "200 OK", make_report(addr))
    except Exception as exc:
        # Keep upstream URLs, credentials and user queries out of client responses and access logs.
        print(f"IP Atlas: report generation failed ({type(exc).__name__}).", file=sys.stderr)
        return respond(start_response, "500 Internal Server Error", {"error": "生成报告失败，请稍后重试。"})
    finally:
        ACTIVE.release()


class LocalServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    multithread = True
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class QuietHandler(WSGIRequestHandler):
    def log_request(self, code="-", size="-"):
        pass


def local_application(environ, start_response):
    host = environ.get("HTTP_HOST", "").split(":")[0].lower()
    environ["ipatlas.local_console"] = host in {"localhost", "127.0.0.1"} and environ.get("REMOTE_ADDR") == "127.0.0.1"
    return application(environ, start_response)


def main():
    parser = argparse.ArgumentParser(description="IP Atlas")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--open-browser", action="store_true")
    parser.add_argument("--production", action="store_true", help="serve on all interfaces with Waitress")
    exports = parser.add_mutually_exclusive_group()
    exports.add_argument("--export-return", metavar="FILE", help="save the three return paths from this host")
    exports.add_argument("--export-vps", metavar="FILE", help="save return paths and the AI endpoint checks from this host")
    parser.add_argument("--origin-ip", help="operator-declared public IP of the collecting VPS, for report comparison")
    args = parser.parse_args()
    if args.export_return or args.export_vps:
        origin = str(public_address(args.origin_ip)) if args.origin_ip else None
        out = Path(args.export_vps or args.export_return)
        if out.exists():
            parser.error("Output file already exists. Choose a new report filename.")
        with ThreadPoolExecutor(max_workers=1) as pool:
            check = pool.submit(platform_measurements) if args.export_vps else None
            result = collect_routes("return", None)
            if check:
                result["platform_checks"] = {**check.result(), "vantage": "collector_host"}
        result["declared_origin_ip"] = origin
        result["vantage"] = "collector_host"
        with out.open("x", encoding="utf-8") as file:
            json.dump(result, file, ensure_ascii=False, indent=2)
        print(f"IP Atlas report saved: {out}")
        return
    port = args.port if args.port is not None else int(os.getenv("PORT", "8137"))
    if args.production:
        try:
            from waitress import serve
        except ImportError:
            sys.exit("Install requirements.txt before using --production.")
        serve(application, host="0.0.0.0", port=port, threads=12, connection_limit=128,
              channel_timeout=30, max_request_body_size=4096, max_request_header_size=8192)
        return
    try:
        httpd = make_server("127.0.0.1", port, local_application, server_class=LocalServer, handler_class=QuietHandler)
    except OSError as exc:
        if args.open_browser and port:
            url = f"http://127.0.0.1:{port}"
            try:
                with build_opener(ProxyHandler({})).open(url + "/api/health", timeout=1) as reply:
                    active = json.loads(reply.read(4096))
                    if active.get("service") == "IP Atlas" and active.get("version") == VERSION:
                        webbrowser.open(url)
                        return
            except (OSError, ValueError, AttributeError):
                pass
        if args.port is not None or os.getenv("PORT"):
            sys.exit(f"Cannot listen on port {port}: {exc}. Try: python server.py --port 0")
        httpd = make_server("127.0.0.1", 0, local_application, server_class=LocalServer, handler_class=QuietHandler)
    url = f"http://127.0.0.1:{httpd.server_port}"
    print(f"IP Atlas  |  {url}  |  Ctrl+C to stop", flush=True)
    if args.open_browser:
        Timer(0.35, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
