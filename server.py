"""HTTP server and JSON API for CryptoLab."""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import ai_service as ai
import crypto_service as cs

ROOT_DIR = Path(__file__).resolve().parent
STATIC_DIR = ROOT_DIR / "static"
MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MB ceiling (files are <= 2-3 MB raw)
MAX_AI_BODY_BYTES = 64 * 1024      # 64 KB ceiling for AI requests


class CryptoLabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[CryptoLab] {self.address_string()} - {fmt % args}\n")

    def _client_ip(self) -> str:
        forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        if forwarded:
            return forwarded
        return self.client_address[0] if self.client_address else "local"

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _read_json(self, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > max_bytes:
            raise ai.AIValidationError("Request payload is too large.") if max_bytes == MAX_AI_BODY_BYTES else ValueError("Payload too large.")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise cs.CryptoError("Invalid JSON request body.") from exc
        if not isinstance(data, dict):
            raise cs.CryptoError("JSON body must be an object.")
        return data

    def _serve_static(self, rel_path: str) -> None:
        clean = unquote(rel_path.lstrip("/")) or "index.html"
        target = (STATIC_DIR / clean).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json(404, {"error": "Not found"})
            return
        mime, _ = mimetypes.guess_type(str(target))
        content_type = f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith("text/") else (mime or "application/octet-stream")
        self._send_bytes(200, content_type, target.read_bytes())

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/health":
                self._send_json(200, {"ok": True, "algorithms": list(cs.RUNNERS.keys())})
                return

            if path == "/api/ai/health":
                self._send_json(200, ai.tutor_service.health())
                return

            if path.startswith("/api/source/"):
                algo_id = path[len("/api/source/") :].strip("/")
                self._send_json(200, cs.get_algorithm_source(algo_id))
                return

            if path == "/" or not path.startswith("/api/"):
                self._serve_static("index.html" if path == "/" else path)
                return

            self._send_json(404, {"error": "Unknown API endpoint"})
        except ai.AIServiceError as exc:
            self._send_json(exc.status_code, {"error": exc.message, "code": exc.code})
        except cs.CryptoError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": f"Internal error: {exc}"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            max_bytes = MAX_AI_BODY_BYTES if path.startswith("/api/ai/") else MAX_BODY_BYTES
            data = self._read_json(max_bytes=max_bytes)

            if path == "/api/ai/chat":
                client_ip = self._client_ip()
                res = ai.tutor_service.chat(
                    message=str(data.get("message", "")),
                    history=data.get("history") if isinstance(data.get("history"), list) else [],
                    context=data.get("context") if isinstance(data.get("context"), dict) else {},
                    beginner_mode=bool(data.get("beginnerMode", False)),
                    client_id=client_ip,
                )
                self._send_json(200, res)
                return

            if path == "/api/ai/explain":
                client_ip = self._client_ip()
                res = ai.tutor_service.explain(
                    action=str(data.get("action", "algorithm")),
                    context=data.get("context") if isinstance(data.get("context"), dict) else {},
                    question=str(data.get("question", "")),
                    beginner_mode=bool(data.get("beginnerMode", False)),
                    client_id=client_ip,
                )
                self._send_json(200, res)
                return

            if path == "/api/preview":
                rows = cs.live_preview(str(data.get("text", "")))
                self._send_json(200, {"rows": rows})
                return

            if path == "/api/run":
                algo_id = str(data.get("id", ""))
                op = str(data.get("op", ""))
                values = data.get("values", {})
                if not isinstance(values, dict):
                    raise cs.CryptoError("values must be an object.")
                result = cs.run_algorithm(algo_id, op, values)
                self._send_json(200, result)
                return

            if path == "/api/keygen":
                algo_id = str(data.get("id", ""))
                self._send_json(200, {"keys": cs.generate_keys(algo_id)})
                return

            if path == "/api/pipeline/run":
                chain = data.get("chain", [])
                if not isinstance(chain, list):
                    raise cs.CryptoError("chain must be a list.")
                res = cs.run_pipeline(
                    [str(x) for x in chain],
                    str(data.get("plaintext", "")),
                    str(data.get("desKey", "")),
                    str(data.get("vigKey", "")),
                )
                self._send_json(200, res)
                return

            if path == "/api/pipeline/verify":
                state = data.get("pipelineState")
                if not isinstance(state, dict):
                    raise cs.CryptoError("Run the pipeline first.")
                res = cs.verify_pipeline(state, bool(data.get("tamper", False)))
                self._send_json(200, res)
                return

            if path == "/api/files/keys":
                self._send_json(200, cs.generate_file_keys())
                return

            if path == "/api/files/encrypt":
                raw_b64 = str(data.get("data", ""))
                raw_bytes = base64.b64decode(raw_b64)
                if len(raw_bytes) > 2 * 1048576:
                    raise cs.CryptoError("File is too large (limit 2 MB).")
                pkg = cs.encrypt_file_payload(
                    raw_bytes,
                    str(data.get("name", "file")),
                    str(data.get("mode", "")),
                    data.get("keys", {}) or {},
                    bool(data.get("sign", False)),
                )
                self._send_json(200, {"package": pkg})
                return

            if path == "/api/files/decrypt":
                pkg = data.get("package")
                if not isinstance(pkg, dict):
                    raise cs.CryptoError("Corrupted or invalid package file.")
                out = cs.decrypt_file_payload(pkg, data.get("keys", {}) or {})
                self._send_json(200, out)
                return

            if path == "/api/files/hash":
                raw_bytes = base64.b64decode(str(data.get("data", "")))
                if len(raw_bytes) > 3_000_000:
                    raise cs.CryptoError("File is too large (limit 2 MB).")
                res = cs.hash_file_bytes(raw_bytes, str(data.get("mode", "")))
                self._send_json(200, res)
                return

            if path == "/api/quiz/generate":
                level = str(data.get("level", "e"))
                self._send_json(200, {"question": cs.generate_quiz_challenge(level)})
                return

            if path == "/api/challenges/generate":
                index = int(data.get("index", 0))
                self._send_json(200, cs.generate_challenge(index))
                return

            if path == "/api/challenges/verify":
                token = str(data.get("token", ""))
                reveal = bool(data.get("reveal", False))
                answer = data.get("answer")
                self._send_json(200, cs.check_challenge(token, answer, reveal=reveal))
                return

            self._send_json(404, {"error": "Unknown API endpoint"})
        except ai.AIServiceError as exc:
            self._send_json(exc.status_code, {"error": exc.message, "code": exc.code})
        except cs.CryptoError as exc:
            self._send_json(400, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": f"Internal error: {exc}"})


def create_server(host: str = "0.0.0.0", port: int = 8000) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), CryptoLabHandler)


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    server = create_server(host, port)
    print(f"CryptoLab server running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
