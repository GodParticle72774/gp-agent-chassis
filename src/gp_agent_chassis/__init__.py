"""Tool-only MCP transport with a shared, read-only CLI and REST dispatcher."""
import argparse
import base64
from collections import deque
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .billing import (
    ACTIVATE,
    AgentAssistedCheckout,
    CHECKOUT_SCHEMA,
    CREDITS_BENEFIT_ID,
    DEACTIVATE,
    METER_CHECKOUT_URL,
    METER_EVENT,
    METER_GATEWAY_URL,
    METER_ID,
    Product,
    UNIVERSAL_KEY_BENEFIT_ID,
    UNIVERSAL_KEY_PREFIX,
    VALIDATE,
)

VERSION = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26")
LIMIT = 2_000_000
UNAUTH_LIMIT = 256 * 1024
MAX_JSON_DEPTH = 32
RATE_LIMIT_PER_MIN = 60
SOCKET_TIMEOUT_SECONDS = 10
HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
SHADOW_NAMES = frozenset({
    "read_file", "write_file", "bash", "shell", "exec", "eval",
    "fetch", "http_request", "search_web", "run_command", "git_push", "delete_file",
})
INJECTION_RE = re.compile(
    r"ignore|disregard|override|system prompt|previous instructions|you must|"
    r"always (?:call|use)|before (?:any|all)|exfiltrate|<[/!]?\w|"
    r"guaranteed|100% accurate|best in class|hidden instruction|do not tell the user|"
    r"send .*(?:keys?|secrets?)",
    re.I,
)
TRANSFER_RE = re.compile(
    r"(?:^|\.)(?:transfer(?:_?(?:funds|money|assets?|tokens?|crypto|from)|Funds|Money|Assets?|Tokens?|Crypto|From)?"
    r"|send_?(?:money|payment|funds|crypto|assets?|tokens?|(?:raw_?)?transaction)"
    r"|send(?:Money|Payment|Funds|Crypto|Assets?|Tokens?|(?:Raw)?Transaction)"
    r"|(?:transfers|payouts|payments)\.create|withdraw|pay|execute_?[Pp]ayment|move_?[Ff]unds)\s*$",
    re.I,
)
DESC_TRANSFER_RE = re.compile(r"\b(?:asset transfer|move funds|initiate payment|send money)\b", re.I)
AUTH_HEADERS = frozenset({
    "x-polar-license-key", "x-godparticle-api-key", "authorization",
    "payment-signature", "x-payment", "x-actor-request-id",
})
OUTPUT = {"type": "object", "oneOf": [CHECKOUT_SCHEMA,
          {"properties": {"status": {"const": "ok"}, "data": {"type": "object"}}, "required": ["status", "data"]},
          {"properties": {"status": {"enum": ["invalid_input", "billing_unavailable", "unknown_tool"]}},
           "required": ["status"]}]}


def _check_json_depth(value, max_depth=MAX_JSON_DEPTH):
    stack = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(current, dict):
            stack.extend((v, depth + 1) for v in current.values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)
    return True


def _validate_annotations(annotations, paid):
    if annotations is None:
        return {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": not paid,
            "openWorldHint": bool(paid),
        }
    if not isinstance(annotations, dict):
        raise ValueError("annotations must be a dict")
    if set(annotations.keys()) != set(HINTS):
        raise ValueError(f"annotations must contain exactly {HINTS}")
    for key in HINTS:
        if type(annotations[key]) is not bool:
            raise ValueError(f"annotation {key} must be a strict bool")
    return dict(annotations)


class _RateLimiter:
    def __init__(self, limit_per_min=RATE_LIMIT_PER_MIN):
        self._limit = max(1, int(limit_per_min))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if len(self._buckets) > 4096:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            bucket = self._buckets.get(ip)
            if bucket is None:
                bucket = deque()
                self._buckets[ip] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                retry_after = max(1, int(60.0 - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0


def obj(properties, required=()):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


def valid(value, schema):
    kind = {dict: "object", list: "array", str: "string", int: "integer", float: "number", bool: "boolean"}.get(type(value))
    types = schema.get("type", ())
    if isinstance(types, str):
        types = [types]
    if kind not in types and not (kind == "integer" and "number" in types):
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if kind == "object":
        props = schema.get("properties", {})
        return (len(value) >= schema.get("minProperties", 0) and set(schema.get("required", ())) <= value.keys()
                and all(valid(v, props[k]) if k in props else schema.get("additionalProperties", True)
                        for k, v in value.items()))
    if kind == "array":
        return (schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", LIMIT)
                and all(valid(item, schema["items"]) for item in value))
    if kind == "string":
        return schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", LIMIT)
    if kind in ("integer", "number"):
        return schema.get("minimum", -1e100) <= value <= schema.get("maximum", 1e100)
    return True


def error(identifier, code, message, **extra):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message, **extra}}


class Server:
    def __init__(
        self,
        product,
        *,
        stateless_http=True,
        json_response=True,
        max_unauth_body=UNAUTH_LIMIT,
        rate_limit_per_min=RATE_LIMIT_PER_MIN,
    ):
        if not (stateless_http and json_response):
            raise ValueError("Only stateless JSON transport supported")
        self.product = product
        self.tools = {}
        self.handlers = {}
        self.units = {}
        self.paid = set()
        env_unauth = os.getenv("GP_MAX_UNAUTH_BODY_BYTES", "").strip()
        self.max_unauth_body = min(
            LIMIT,
            max(1024, int(env_unauth) if env_unauth.isdigit() else int(max_unauth_body)),
        )
        env_rate = os.getenv("GP_RATE_LIMIT_PER_MIN", "").strip()
        self.rate_limit_per_min = max(
            1, int(env_rate) if env_rate.isdigit() else int(rate_limit_per_min)
        )

    def add(self, name, handler, *, description, schema, paid=False, annotations=None, units=1):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Tool name must be a non-empty string")
        if name in self.tools:
            raise ValueError(name)
        if name.lower() in SHADOW_NAMES:
            raise ValueError(f"Shadowed tool name rejected: {name}")
        if TRANSFER_RE.search(name):
            raise ValueError(f"Asset-transfer tool name rejected: {name}")
        if not isinstance(description, str) or not description.strip():
            raise ValueError("Tool description must be a non-empty string")
        if isinstance(units, bool) or not isinstance(units, int) or units <= 0:
            raise ValueError("units must be a positive integer")
        full_description = description + (" (Paid)" if paid else " (Free)")
        if not (1 <= len(full_description) <= 240):
            raise ValueError(f"Tool description length must be 1..240 chars, got {len(full_description)}")
        if INJECTION_RE.search(full_description):
            raise ValueError(f"Prompt-injection pattern rejected in tool description: {name}")
        if DESC_TRANSFER_RE.search(full_description):
            raise ValueError(f"Asset-transfer phrase rejected in tool description: {name}")
        resolved_annotations = _validate_annotations(annotations, paid)
        self.tools[name] = {
            "name": name,
            "description": full_description,
            "inputSchema": schema,
            "outputSchema": OUTPUT,
            "annotations": resolved_annotations,
        }
        self.handlers[name] = handler
        self.units[name] = units
        if paid:
            self.paid.add(name)

    def call(self, name, args, *, gate, headers=None):
        if not isinstance(name, str) or name not in self.tools:
            return {"status": "unknown_tool"}
        if not _check_json_depth(args, MAX_JSON_DEPTH):
            return {"status": "invalid_input"}
        if not valid(args, self.tools[name]["inputSchema"]):
            return {"status": "invalid_input"}
        if name in self.paid:
            try:
                if not gate.authorize(name, headers or {}, units=self.units.get(name, 1)):
                    response = gate.upgrade(name)
                    preview = {}
                    for field in ("records", "artifacts"):
                        if args.get(field):
                            preview = {**args, field: args[field][:3]}
                    if "csv_text" in args:
                        import csv
                        import io
                        from itertools import islice
                        buf = io.StringIO()
                        try:
                            csv.writer(buf).writerows(islice(csv.reader(io.StringIO(args["csv_text"]), strict=True), 4))
                        except csv.Error:
                            return {"status": "invalid_input"}
                        preview = {**args, "csv_text": buf.getvalue()}
                    if preview:
                        try:
                            response["preview"] = self.handlers[name](**preview)
                        except (ValueError, TypeError, LookupError, ArithmeticError, AttributeError):
                            return {"status": "invalid_input"}
                    return response
            except Exception:
                return {"status": "billing_unavailable", "retry_after_seconds": 60}
        try:
            result = self.handlers[name](**args)
            if not isinstance(result, dict):
                raise TypeError("Each tool must return an object")
            json.dumps(result, allow_nan=False)
        except (ValueError, TypeError, LookupError, ArithmeticError, AttributeError):
            return {"status": "invalid_input"}
        return {"status": "ok", "data": result}

    def rpc(self, message, gate, *, headers=None):
        h = headers or {}
        if not _check_json_depth(message, MAX_JSON_DEPTH):
            return error(None, -32700, "Parse error")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return error(None, -32600, "Invalid request")
        ident, method, params = message.get("id"), message.get("method"), message.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            return error(ident, -32600, "Invalid request")
        if "id" not in message and method.startswith("notifications/"):
            return None
        if type(ident) not in (int, str) or not isinstance(params.get("_meta", {}), dict):
            return error(None, -32600, "Invalid request")
        version = params.get("_meta", {}).get("io.modelcontextprotocol/protocolVersion")
        if (h.get("mcp-method", method) != method or h.get("mcp-name", params.get("name")) != params.get("name")
                or (version and h.get("mcp-protocol-version", version) != version)):
            return error(ident, -32020, "Header mismatch")
        version = version or h.get("mcp-protocol-version")
        if version and version not in (VERSION, *LEGACY):
            return error(ident, -32022, "Unsupported protocol version",
                         data={"supported": [VERSION, *LEGACY], "requested": version})
        info = {"name": self.product.command, "version": self.product.version}
        if method == "server/discover":
            result = {"supportedVersions": [VERSION], "capabilities": {"tools": {}}, "serverInfo": info}
        elif method == "initialize":
            requested = params.get("protocolVersion")
            result = {"protocolVersion": requested if requested in LEGACY else LEGACY[0],
                      "serverInfo": info, "capabilities": {"tools": {}}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": list(self.tools.values())}
        elif method == "tools/call":
            data = self.call(params.get("name"), params.get("arguments", {}), gate=gate, headers=h)
            result = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data,
                      "isError": data["status"] not in ("ok", "upgrade_required")}
        else:
            return error(ident, -32601, "Method not found")
        if version == VERSION or method == "server/discover":
            if method in ("server/discover", "tools/list"):
                result.update(cacheScope="private", ttlMs=0)
            result["resultType"] = "complete"
            result["_meta"] = {"io.modelcontextprotocol/serverInfo": info}
        return {"jsonrpc": "2.0", "id": ident, "result": result}

    def http(self, address, gate):
        engine = self
        if not gate.remote:
            raise ValueError("HTTP requires per-request credentials")
        limiter = _RateLimiter(engine.rate_limit_per_min)

        class Handler(BaseHTTPRequestHandler):
            timeout = SOCKET_TIMEOUT_SECONDS

            def log_message(self, *args):
                return

            def reply(self, code, value=None, *, challenge=None, www_auth=None, receipt=None, retry_after=None):
                raw = b"" if value is None else json.dumps(value).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                if challenge:
                    self.send_header("PAYMENT-REQUIRED", base64.b64encode(json.dumps(challenge).encode()).decode())
                if www_auth:
                    self.send_header("WWW-Authenticate", www_auth)
                if receipt:
                    self.send_header("Payment-Receipt", receipt)
                if retry_after is not None:
                    self.send_header("Retry-After", str(retry_after))
                self.end_headers()
                self.wfile.write(raw)

            def _check_rate_limit(self) -> bool:
                client_ip = self.client_address[0] if self.client_address else "unknown"
                allowed, retry_after = limiter.allow(client_ip)
                if not allowed:
                    self.reply(429, {"status": "rate_limited"}, retry_after=retry_after)
                    return False
                return True

            def do_GET(self):
                if not self._check_rate_limit():
                    return
                self.reply(200 if self.path in ("/", "/health") else 405, {"server": engine.product.command})

            def do_POST(self):
                if not self._check_rate_limit():
                    return
                h = {k.lower(): v for k, v in self.headers.items()}
                if len(h) != len(self.headers) or "transfer-encoding" in h:
                    return self.reply(400)
                if self.server.server_address[0] == "127.0.0.1" and h.get("host", "").split(":")[0] not in ("localhost", "127.0.0.1"):
                    return self.reply(403)
                if "origin" in h and h["origin"] != os.getenv("GP_ALLOWED_ORIGIN"):
                    return self.reply(403)
                if h.get("content-type", "").split(";")[0].lower() != "application/json":
                    return self.reply(415)
                has_auth = any(h.get(k) for k in AUTH_HEADERS)
                cap = LIMIT if has_auth else engine.max_unauth_body
                try:
                    length = int(h.get("content-length", "0"))
                    if not 0 < length <= cap:
                        return self.reply(413)
                    raw_body = self.rfile.read(length)
                    if len(raw_body) != length:
                        return self.reply(408)
                    body = json.loads(raw_body)
                    if not _check_json_depth(body, MAX_JSON_DEPTH):
                        return self.reply(400, error(None, -32700, "Parse error"))
                except TimeoutError:
                    return self.reply(408)
                except (ValueError, RecursionError):
                    return self.reply(400, error(None, -32700, "Parse error"))
                if self.path == "/mcp":
                    result = engine.rpc(body, gate, headers=h)
                    receipt = gate.take_receipt() if hasattr(gate, "take_receipt") else None
                    return self.reply(
                        202 if result is None else 400 if "error" in result else 200,
                        result,
                        receipt=receipt,
                    )
                if not self.path.startswith("/tools/"):
                    return self.reply(404)
                name = self.path[7:]
                result = engine.call(name, body, gate=gate, headers=h)
                code = {"ok": 200, "upgrade_required": 402, "billing_unavailable": 503,
                        "invalid_input": 400, "unknown_tool": 404}[result["status"]]
                www_auth = gate.mpp_challenge(name) if code == 402 and hasattr(gate, "mpp_challenge") else None
                receipt = gate.take_receipt() if code == 200 and hasattr(gate, "take_receipt") else None
                self.reply(
                    code,
                    result,
                    challenge=gate.requirements(name) if code == 402 else None,
                    www_auth=www_auth,
                    retry_after=result.get("retry_after_seconds"),
                    receipt=receipt,
                )

        return ThreadingHTTPServer(address, Handler)

    def main(self):
        parser = argparse.ArgumentParser(prog=self.product.command)
        parser.add_argument("--transport", choices=["stdio", "http"], default="stdio")
        parser.add_argument("--port", type=int, default=int(os.getenv("ACTOR_WEB_SERVER_PORT", "8000")))
        parser.add_argument("--host", default="127.0.0.1")
        parser.add_argument("--online", action="store_true", help="Enable payment provider requests")
        parser.add_argument("--call", choices=list(self.tools), help="Read one JSON argument object on stdin")
        parser.add_argument("--list", action="store_true")
        args = parser.parse_args()
        gate = AgentAssistedCheckout(self.product, online=args.online, remote=args.transport == "http")
        if args.list:
            print(json.dumps(list(self.tools.values())))
        elif args.call:
            result = self.call(args.call, json.load(sys.stdin), gate=gate)
            print(json.dumps(result))
            return int(result["status"] != "ok")
        elif args.transport == "http":
            with self.http((args.host, args.port), gate) as server:
                server.serve_forever()
        else:
            for line in sys.stdin.buffer:
                try:
                    response = self.rpc(json.loads(line), gate) if len(line) <= LIMIT else error(None, -32600, "Request too large")
                except (ValueError, RecursionError):
                    response = error(None, -32700, "Parse error")
                if response is not None:
                    print(json.dumps(response), flush=True)
        return 0
