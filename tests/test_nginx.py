from collections import defaultdict
from email.message import Message
import gzip
from http.client import HTTPConnection
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest

from anti_fingerprint.catalog import stack
from anti_fingerprint.reference.wrapper import ResponseWrapper

NGINX = os.environ.get("TEST_NGINX")
BROWSER = os.environ.get("TEST_CHROMIUM")
WAPPALYZER = os.environ.get("TEST_WAPPALYZER")
HTML = "<html><head><title>Fixture</title></HEAD><body>Tiếng Việt</BODY></html>"
PARTIAL = "<main>Not a complete document</main>"
MANY_TAGS = "<head></HEAD><head></head><body></body><body></BODY>"
BROWSER_HTML = '''<!doctype html><html><head><title>Browser</title></head><body>
<main id="technology">waiting</main><script>
addEventListener('load', () => {
    const generator = document.querySelector('meta[name="generator"]');
    const url = document.querySelector('script[src="/static/wordpress/wordpress.min.js"]');
    document.querySelector('#technology').textContent =
        [generator?.content.split(' ')[0], !!url, typeof window.wp_username].join('|');
});
</script></body></html>'''


class DetectorInput(HTMLParser):
    def __init__(self, headers, body):
        super().__init__()
        self.headers = defaultdict(list)
        self.meta = defaultdict(list)
        self.scripts = []
        for name, value in headers:
            self.headers[name.lower()].append(value)
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "meta" and values.get("name") and values.get("content"):
            self.meta[values["name"]].append(values["content"])
        if tag == "script" and values.get("src"):
            self.scripts.append(values["src"])

    def snapshot(self):
        return {"headers": self.headers, "meta": self.meta, "scriptSrc": self.scripts}


class ReferenceResponse:
    class Headers(Message):
        add = Message.add_header

    def __init__(self, headers):
        self.headers = self.Headers()
        for name, value in headers:
            self.headers.add(name, value)


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path.endswith(".js"):
            body, content_type = b"// Fixture script", "application/javascript"
        elif self.path == "/json":
            body, content_type = b'{"ok": true}', "application/json"
        else:
            body = {
                "/partial": PARTIAL, "/many": MANY_TAGS, "/browser": BROWSER_HTML,
            }.get(self.path, HTML).encode()
            content_type = "text/html; charset=utf-8"
        encoding = "gzip" in self.headers.get("Accept-Encoding", "")
        if encoding:
            body = gzip.compress(body)

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Powered-By", "Origin")
        self.send_header("Set-Cookie", "origin=ok")
        self.send_header("ETag", '"origin"')
        self.send_header("X-Origin-Encoding", "gzip" if encoding else "identity")
        self.send_header("X-Origin-Preserved", self.headers.get("X-Preserved", "missing"))
        if encoding:
            self.send_header("Content-Encoding", "gzip")
        # Explicit chunking splits both closing tags and UTF-8 code points.
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for start in range(0, len(body), 7):
            chunk = body[start:start + 7]
            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")


@unittest.skipUnless(NGINX, "Set TEST_NGINX to Nginx with njs")
class LiveNginxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "logs").mkdir()
        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(origin.server_close)
        self.addCleanup(origin.shutdown)
        with socket.socket() as listening:
            listening.bind(("127.0.0.1", 0))
            self.port = listening.getsockname()[1]

        conf = self.root / "nginx.conf"
        module = os.environ.get("TEST_NJS_MODULE")
        load_module = f"load_module {json.dumps(module)};" if module else ""
        conf.write_text(f"""
            {load_module}
            daemon off;
            pid nginx.pid;
            error_log {self.root}/errors.log info;
            events {{ worker_connections 64; }}
            http {{
                client_body_temp_path client_temp;
                proxy_temp_path proxy_temp;
                fastcgi_temp_path fastcgi_temp;
                uwsgi_temp_path uwsgi_temp;
                scgi_temp_path scgi_temp;
                log_format fixture '$request_uri';
                access_log {self.root}/access.log fixture;
                gzip on;
                add_header X-Security intact always;
                include sites.conf;
            }}
        """)
        self.sites = self.root / "sites.conf"
        self.sites.write_text(f"""
            server {{
                listen 127.0.0.1:{self.port} default_server;
                server_name active.test;
                proxy_set_header X-Preserved yes;
                location / {{
                    proxy_buffering off;
                    proxy_pass http://127.0.0.1:{origin.server_port};
                }}
                location /json {{
                    add_header X-Local intact;
                    proxy_pass http://127.0.0.1:{origin.server_port};
                }}
            }}
            server {{
                listen 127.0.0.1:{self.port};
                server_name sibling.test;
                return 200 "sibling";
            }}
        """)
        self.original = self.sites.read_bytes()
        self.options = ["--config", str(conf), "--prefix", str(self.root), "--nginx", NGINX]
        self.process = subprocess.Popen(
            [NGINX, "-p", str(self.root), "-c", str(conf)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(self.stop_nginx)
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.fail(self.process.stderr.read().decode())
            try:
                self.get()
                break
            except OSError:
                time.sleep(.05)
        else:
            self.fail("Nginx did not start.")

    def stop_nginx(self):
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.process.stderr.close()

    def get(self, path="/", host="active.test", encoding="identity"):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=4)
        try:
            conn.request("GET", path, headers={"Host": host, "Accept-Encoding": encoding})
            response = conn.getresponse()
            data = response.read()
            if response.getheader("Content-Encoding") == "gzip":
                data = gzip.decompress(data)
            return response, data.decode()
        finally:
            conn.close()

    def cli(self, command, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-m", "anti_fingerprint.cli", command, *self.options, *args],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, expected, result.stdout)
        return result.stdout

    def test_preview_apply_compare_and_rollback(self):
        args = ("--site", "active.test", "--tech", "WordPress,Express,Apache,1C-Bitrix")
        preview = self.cli("preview", *args)
        self.assertIn("Response header: Server:", preview)
        self.assertIn("JavaScript global: window.wp_username", preview)
        self.assertEqual(self.sites.read_bytes(), self.original)
        self.assertFalse((self.root / ".anti-fingerprint").exists())
        baseline = self.get()[0].headers.get_all("Server")
        self.assertEqual(self.get(encoding="gzip")[0].getheader("X-Origin-Encoding"), "gzip")
        self.assertIn("Nginx reloaded", self.cli("apply", *args, "--yes"))
        self.assertIn("No configuration changes.", self.cli("apply", *args, "--yes"))

        payload = stack(["WordPress", "Express", "Apache", "1C-Bitrix"])
        wrapper = ResponseWrapper(payload)
        for path, source in (("/", HTML), ("/partial", PARTIAL), ("/many", MANY_TAGS)):
            response, data = self.get(path, encoding="gzip")
            self.assertEqual(data, wrapper.apply_html(source))
            self.assertEqual(response.headers.get_all("X-Powered-By"), ["Origin", "Express"])
            self.assertEqual(response.headers.get_all("Set-Cookie"), ["origin=ok", "1C-Bitrix"])
            self.assertEqual(response.headers.get_all("Server"), baseline + [payload["headers"]["Server"]])
            self.assertEqual(response.getheader("X-Security"), "intact")
            self.assertEqual(response.getheader("X-Origin-Encoding"), "identity")
            self.assertEqual(response.getheader("X-Origin-Preserved"), "yes")
            self.assertIsNone(response.getheader("ETag"))
        response, data = self.get("/json")
        self.assertEqual(data, '{"ok": true}')
        self.assertEqual(response.getheader("X-Local"), "intact")
        self.assertIsNone(response.getheader("X-Security"))
        self.assertEqual(response.getheader("ETag"), '"origin"')
        sibling, data = self.get(host="sibling.test")
        self.assertEqual(data, "sibling")
        self.assertIsNone(sibling.getheader("X-Powered-By"))
        self.assertIn("WordPress, Express", self.cli("status", "--site", "active.test"))

        # Roll back a replacement and then the initial install. Preserve a manual edit.
        self.cli("apply", "--site", "active.test", "--tech", "Express", "--yes")
        self.assertEqual(self.get()[1], HTML)
        self.cli("rollback", "--site", "active.test", "--yes")
        self.assertEqual(self.get()[1], wrapper.apply_html(HTML))
        self.sites.write_bytes(self.sites.read_bytes().replace(
            b"server_name active.test;", b"server_name renamed.test active.test;"
        ) + b"# manual edit\n")
        self.assertIn("Changed outside anti-fingerprint", self.cli("status"))
        self.cli("rollback", "--site", "renamed.test", "--yes")
        self.assertEqual(self.get()[1], HTML)
        self.assertEqual(self.sites.read_bytes(), self.original.replace(
            b"server_name active.test;", b"server_name renamed.test active.test;"
        ) + b"# manual edit\n")

    @unittest.skipUnless(BROWSER, "Set TEST_CHROMIUM to run the browser test")
    def test_browser_meta_url_and_global(self):
        self.cli("apply", "--site", "active.test", "--tech", "WordPress", "--yes")
        result = subprocess.run([
            BROWSER, "--headless", "--no-sandbox", "--disable-gpu",
            "--disable-background-networking", "--no-proxy-server",
            f"--user-data-dir={self.root / 'browser'}", "--dump-dom",
            f"http://127.0.0.1:{self.port}/browser",
        ], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('<main id="technology">WordPress|true|object</main>', result.stdout)
        self.assertIn("/static/wordpress/wordpress.min.js", (self.root / "access.log").read_text())

    @unittest.skipUnless(WAPPALYZER and shutil.which("node"), "Set TEST_WAPPALYZER to an unpacked Chromium extension")
    def test_detector_results_against_reference_wrapper(self):
        original, original_body = self.get()
        names = ["WordPress", "Express"]
        wrapper = ResponseWrapper(stack(names))
        wrapped = wrapper.apply_headers(ReferenceResponse(original.getheaders()))
        self.cli("apply", "--site", "active.test", "--tech", ",".join(names), "--yes")
        installed, installed_body = self.get()
        samples = (
            DetectorInput(original.getheaders(), original_body),
            DetectorInput(wrapped.headers.items(), wrapper.apply_html(original_body)),
            DetectorInput(installed.getheaders(), installed_body),
        )
        detector = Path(__file__).with_name("detect.cjs")
        result = subprocess.run(
            ["node", str(detector), WAPPALYZER], capture_output=True, text=True,
            input=json.dumps([sample.snapshot() for sample in samples]), timeout=10, check=True,
        )
        before, reference, after = json.loads(result.stdout)
        self.assertEqual(after, reference)
        self.assertTrue(set(names).issubset(set(after) - set(before)), (before, reference, after))


if __name__ == "__main__":
    unittest.main()
