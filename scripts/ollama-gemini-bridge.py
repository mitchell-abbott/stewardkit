#!/usr/bin/env python3
"""Loopback-only Gemini v1beta -> Ollama OpenAI chat-completions bridge.

Used as an automatic fallback transport for Antigravity (`agy` CLI) Tier 2
Phase 2B smoke tests when native `customEndpoints` fails or is unsupported.
Python 3 stdlib only — zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import http.server
import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_REQUEST_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB


def _is_loopback_ip(host: str) -> bool:
    stripped = host.strip().strip("[]")
    try:
        return ipaddress.ip_address(stripped).is_loopback
    except ValueError:
        return False


def _is_loopback_host(host: str) -> bool:
    lowered = host.strip().strip("[]").lower()
    if lowered == "localhost":
        return True
    return _is_loopback_ip(lowered)


def _parse_listen_addr(raw: str) -> tuple[str, int]:
    value = raw.strip()
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or end + 1 >= len(value) or value[end + 1] != ":":
            raise ValueError(f"invalid --listen address: {raw!r}")
        host = value[1:end]
        port_str = value[end + 2 :]
    else:
        if ":" not in value:
            raise ValueError(f"invalid --listen address: {raw!r}")
        host, port_str = value.rsplit(":", 1)
    if not _is_loopback_ip(host):
        raise ValueError(f"--listen must bind strictly to 127.0.0.1 or ::1 (got {host!r})")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError(f"invalid port in --listen: {port}")
    return host, port


def _validate_ollama_url(raw: str) -> str:
    parsed = urllib.parse.urlsplit(raw.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"--ollama-url must use http or https (got {parsed.scheme!r})")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--ollama-url must not include userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("--ollama-url must not include query or fragment components")
    if not parsed.hostname or not _is_loopback_host(parsed.hostname):
        raise ValueError(
            f"--ollama-url must target loopback (127.0.0.1, ::1, or localhost), got {parsed.hostname!r}"
        )
    return raw.strip().rstrip("/")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.URLError("upstream redirects are disallowed")


def _lowercase_schema_types(node: Any) -> Any:
    """Recursively lowercase Gemini JSON Schema type enums (e.g. OBJECT -> object)."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "type" and isinstance(v, str):
                out[k] = v.lower()
            elif k == "nullable" and isinstance(v, bool):
                continue
            else:
                out[k] = _lowercase_schema_types(v)
        return out
    if isinstance(node, list):
        return [_lowercase_schema_types(item) for item in node]
    return node


def gemini_to_openai_request(payload: dict[str, Any], default_model: str) -> dict[str, Any]:
    """Translate a Gemini v1beta generateContent body into Ollama /v1/chat/completions."""
    messages: list[dict[str, Any]] = []

    system_instruction = payload.get("systemInstruction")
    if isinstance(system_instruction, dict):
        sys_parts_raw = system_instruction.get("parts")
        if isinstance(sys_parts_raw, list):
            sys_parts = [
                p.get("text", "")
                for p in sys_parts_raw
                if isinstance(p, dict) and isinstance(p.get("text"), str)
            ]
            if sys_parts:
                messages.append({"role": "system", "content": "\n".join(sys_parts)})

    pending_calls: dict[str, list[str]] = {}
    call_counter = 0

    contents_raw = payload.get("contents")
    contents = contents_raw if isinstance(contents_raw, list) else []

    for content in contents:
        if not isinstance(content, dict):
            continue
        raw_role = str(content.get("role", "user")).lower()
        parts_raw = content.get("parts")
        if not isinstance(parts_raw, list):
            continue

        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        tool_responses: list[dict[str, Any]] = []

        for part in parts_raw:
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("text"), str):
                text_chunks.append(part["text"])
            elif isinstance(part.get("functionCall"), dict):
                fc = part["functionCall"]
                fn_name = str(fc.get("name", ""))
                fn_args = fc.get("args", {})
                call_counter += 1
                call_id = f"call_{call_counter}"
                pending_calls.setdefault(fn_name, []).append(call_id)
                tool_calls.append(
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": fn_name,
                            "arguments": json.dumps(fn_args),
                        },
                    }
                )
            elif isinstance(part.get("functionResponse"), dict):
                fr = part["functionResponse"]
                fn_name = str(fr.get("name", ""))
                fn_resp = fr.get("response", {})
                ids = pending_calls.get(fn_name)
                if ids:
                    call_id = ids.pop(0)
                else:
                    call_counter += 1
                    call_id = f"call_{call_counter}"
                tool_responses.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": fn_name,
                        "content": json.dumps(fn_resp),
                    }
                )

        if raw_role == "model":
            msg: dict[str, Any] = {"role": "assistant"}
            msg["content"] = "\n".join(text_chunks) if text_chunks else None
            if tool_calls:
                msg["tool_calls"] = tool_calls
            if msg["content"] is not None or tool_calls:
                messages.append(msg)
        else:
            for tr in tool_responses:
                messages.append(tr)
            if text_chunks:
                messages.append({"role": "user", "content": "\n".join(text_chunks)})

    openai_req: dict[str, Any] = {
        "model": default_model,
        "messages": messages,
        "stream": False,
    }

    tools_out: list[dict[str, Any]] = []
    tools_raw = payload.get("tools")
    tools_list = tools_raw if isinstance(tools_raw, list) else []
    for tool_block in tools_list:
        if not isinstance(tool_block, dict):
            continue
        decls_raw = tool_block.get("functionDeclarations")
        if not isinstance(decls_raw, list):
            continue
        for decl in decls_raw:
            if not isinstance(decl, dict) or not decl.get("name"):
                continue
            fn_def: dict[str, Any] = {"name": str(decl["name"])}
            if isinstance(decl.get("description"), str):
                fn_def["description"] = decl["description"]
            params = decl.get("parametersJsonSchema")
            if not isinstance(params, dict):
                params = decl.get("parameters")
            if isinstance(params, dict):
                fn_def["parameters"] = _lowercase_schema_types(params)
            tools_out.append({"type": "function", "function": fn_def})

    if tools_out:
        openai_req["tools"] = tools_out

    return openai_req


def openai_to_gemini_response(payload: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Translate an Ollama /v1/chat/completions response into Gemini v1beta format."""
    choices = payload.get("choices")
    parts: list[dict[str, Any]] = []
    tool_call_count = 0

    if isinstance(choices, list) and choices:
        message = choices[0].get("message", {}) if isinstance(choices[0], dict) else {}
        if isinstance(message, dict):
            content = message.get("content")
            if isinstance(content, str) and content != "":
                parts.append({"text": content})
            raw_calls = message.get("tool_calls")
            if isinstance(raw_calls, list):
                for tc in raw_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function", {})
                    if not isinstance(fn, dict):
                        continue
                    fn_name = str(fn.get("name", ""))
                    raw_args = fn.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                        except json.JSONDecodeError:
                            parsed_args = {"raw": raw_args}
                    elif isinstance(raw_args, dict):
                        parsed_args = raw_args
                    else:
                        parsed_args = {}
                    parts.append({"functionCall": {"name": fn_name, "args": parsed_args}})
                    tool_call_count += 1

    if not parts:
        parts.append({"text": ""})

    usage = payload.get("usage", {}) if isinstance(payload.get("usage"), dict) else {}
    prompt_tokens = int(usage.get("prompt_tokens", 0) or 0)
    completion_tokens = int(usage.get("completion_tokens", 0) or 0)
    total_tokens = int(usage.get("total_tokens", prompt_tokens + completion_tokens) or 0)

    gemini_resp: dict[str, Any] = {
        "candidates": [
            {
                "content": {"role": "model", "parts": parts},
                "finishReason": "STOP",
                "index": 0,
            }
        ],
        "usageMetadata": {
            "promptTokenCount": prompt_tokens,
            "candidatesTokenCount": completion_tokens,
            "totalTokenCount": total_tokens,
        },
    }
    return gemini_resp, tool_call_count


class BridgeHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        ollama_url: str,
        default_model: str,
        timeout: int,
    ) -> None:
        if isinstance(ipaddress.ip_address(server_address[0]), ipaddress.IPv6Address):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, BridgeHandler)
        self.ollama_url = ollama_url
        self.default_model = default_model
        self.timeout_secs = timeout
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )


class BridgeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        srv: BridgeHTTPServer = self.server  # type: ignore[assignment]
        self.connection.settimeout(srv.timeout_secs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default noisy request logging; emit safe structured lines below.
        return

    def _emit_log(self, status: int, tool_calls: int = 0) -> None:
        path_only = urllib.parse.urlsplit(self.path).path
        sys.stderr.write(f"{self.command} {path_only} -> {status} (tool_calls={tool_calls})\n")
        sys.stderr.flush()

    def _send_json(
        self,
        status: int,
        obj: Any,
        tool_calls: int = 0,
        close: bool = False,
    ) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self._emit_log(status, tool_calls)

    def _send_sse(self, status: int, obj: Any, tool_calls: int = 0) -> None:
        body = (f"data: {json.dumps(obj)}\n\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self._emit_log(status, tool_calls)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"ok": True})
            return
        self._send_json(404, {"error": {"code": 404, "message": "not found"}}, close=True)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        is_generate = parsed.path.startswith("/v1beta/models/") and parsed.path.endswith(
            ":generateContent"
        )
        is_stream = parsed.path.startswith("/v1beta/models/") and parsed.path.endswith(
            ":streamGenerateContent"
        )
        if not (is_generate or is_stream):
            self._send_json(
                404,
                {"error": {"code": 404, "message": "unsupported endpoint"}},
                close=True,
            )
            return

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(
                411,
                {"error": {"code": 411, "message": "Content-Length required"}},
                close=True,
            )
            return
        try:
            content_length = int(raw_len)
        except ValueError:
            self._send_json(
                400,
                {"error": {"code": 400, "message": "invalid Content-Length"}},
                close=True,
            )
            return
        if content_length < 0:
            self._send_json(
                400,
                {"error": {"code": 400, "message": "negative Content-Length"}},
                close=True,
            )
            return
        if content_length > MAX_REQUEST_BYTES:
            self._send_json(
                413,
                {"error": {"code": 413, "message": "request body exceeds 4 MiB limit"}},
                close=True,
            )
            return

        try:
            raw_body = self.rfile.read(content_length)
        except OSError:
            self._send_json(
                400,
                {"error": {"code": 400, "message": "failed to read request body"}},
                close=True,
            )
            return
        if len(raw_body) != content_length:
            self._send_json(
                400,
                {"error": {"code": 400, "message": "incomplete request body"}},
                close=True,
            )
            return

        try:
            gemini_req = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                400,
                {"error": {"code": 400, "message": "invalid JSON body"}},
                close=True,
            )
            return
        if not isinstance(gemini_req, dict):
            self._send_json(
                400,
                {"error": {"code": 400, "message": "JSON object required"}},
                close=True,
            )
            return

        srv: BridgeHTTPServer = self.server  # type: ignore[assignment]
        openai_req = gemini_to_openai_request(gemini_req, srv.default_model)
        target_url = f"{srv.ollama_url}/v1/chat/completions"
        req = urllib.request.Request(
            target_url,
            data=json.dumps(openai_req).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with srv.opener.open(req, timeout=srv.timeout_secs) as resp:
                ollama_raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            exc.close()
            self._send_json(
                502,
                {"error": {"code": exc.code, "message": f"upstream HTTP {exc.code}"}},
            )
            return
        except (urllib.error.URLError, TimeoutError, OSError):
            self._send_json(502, {"error": {"code": 502, "message": "upstream unavailable"}})
            return

        if len(ollama_raw) > MAX_RESPONSE_BYTES:
            self._send_json(
                502,
                {"error": {"code": 502, "message": "upstream response exceeds 16 MiB limit"}},
            )
            return

        try:
            ollama_resp = json.loads(ollama_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(502, {"error": {"code": 502, "message": "invalid upstream JSON"}})
            return
        if not isinstance(ollama_resp, dict):
            self._send_json(
                502,
                {"error": {"code": 502, "message": "invalid upstream JSON object"}},
            )
            return

        gemini_resp, tool_call_count = openai_to_gemini_response(ollama_resp)
        query = urllib.parse.parse_qs(parsed.query)
        wants_sse = "sse" in query.get("alt", [])

        if is_stream:
            if wants_sse:
                self._send_sse(200, gemini_resp, tool_call_count)
            else:
                self._send_json(200, [gemini_resp], tool_call_count)
        else:
            self._send_json(200, gemini_resp, tool_call_count)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Loopback-only Gemini v1beta -> Ollama /v1/chat/completions bridge"
    )
    parser.add_argument("--listen", default="127.0.0.1:11435")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--default-model", required=True)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)

    try:
        host, port = _parse_listen_addr(args.listen)
        ollama_url = _validate_ollama_url(args.ollama_url)
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    if args.timeout < 1:
        sys.stderr.write("error: --timeout must be >= 1\n")
        return 2

    server = BridgeHTTPServer((host, port), ollama_url, args.default_model, args.timeout)
    display_host = f"[{host}]" if ":" in host else host
    sys.stderr.write(
        f"ollama-gemini-bridge listening on http://{display_host}:{port} -> {ollama_url} (model={args.default_model})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
