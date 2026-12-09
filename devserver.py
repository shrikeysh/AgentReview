"""Zero-dependency dev server exposing the same API contract as api.py.

Run:  python3 devserver.py     (http://127.0.0.1:8000)
Use it to try the project without installing anything; use api.py (FastAPI) for deployment.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agentreview import MAX_CODE_CHARS, FixEngine, Orchestrator, llm_from_env

INDEX = Path(__file__).parent / "static" / "index.html"


def make_handler(orchestrator):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            if os.environ.get("QUIET") != "1":
                super().log_message(*args)

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                return self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
            if self.path == "/api/health":
                return self._send(200, {"status": "ok", "llm": orchestrator.llm.name,
                                        "agents": sorted(orchestrator.agents)})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path not in ("/api/review", "/api/fix"):
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_CODE_CHARS * 4:
                    return self._send(413, {"error": "request too large"})
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("body must be a JSON object")
                filename = str(body.get("filename") or "snippet.py")[:120]
                if self.path == "/api/fix":
                    code = body.get("code")
                    if not isinstance(code, str) or not code.strip() or len(code) > MAX_CODE_CHARS:
                        raise ValueError(f"code must be a non-empty string of at most {MAX_CODE_CHARS} characters")
                    engine = FixEngine(Orchestrator(semgrep=False))
                    return self._send(200, engine.fix(code, filename, include_unsafe=bool(body.get("include_unsafe"))))
                self._send(200, orchestrator.review(body.get("code"), filename))
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(422, {"error": str(exc)})

    return Handler


def create_server(orchestrator, host="127.0.0.1", port=8000):
    return ThreadingHTTPServer((host, port), make_handler(orchestrator))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    srv = create_server(Orchestrator(llm_from_env()), port=port)
    print(f"AgentReview dev server on http://127.0.0.1:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
