"""Run the demo web app and Nginx in the same container."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import signal
import subprocess
from threading import Thread

APP_ADDRESS = ("127.0.0.1", 8000)
NGINX_COMMAND = ["nginx", "-g", "daemon off;"]


class DemoApp(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            content_type = "text/html; charset=utf-8"
            body = b"""<!doctype html>
<html>
<head><title>Anti-fingerprint demo</title></head>
<body><h1>Demo web app</h1></body>
</html>
"""
        elif self.path == "/static/wordpress/wordpress.min.js":
            content_type = "application/javascript"
            body = b"// Local demo resource\n"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    with ThreadingHTTPServer(APP_ADDRESS, DemoApp) as app:
        Thread(target=app.serve_forever, daemon=True).start()
        nginx = subprocess.Popen(NGINX_COMMAND)

        def stop(_signum, _frame):
            if nginx.poll() is None:
                nginx.send_signal(signal.SIGQUIT)

        for signum in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM):
            signal.signal(signum, stop)
        try:
            return nginx.wait()
        finally:
            app.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
