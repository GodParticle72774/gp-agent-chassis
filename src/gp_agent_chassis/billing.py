"""Billing boundary. No caller arguments are sent to payment providers."""
import base64
from contextlib import closing
import hashlib
import hmac
from datetime import datetime
import json
import math
import os
import re
import sqlite3
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import quote, urlsplit

ORG = "f4121c09-d927-4b20-a0cb-bf35d3f4c895"
METER_ID = "e40570bd-9295-4fa9-b5a4-14329df42591"
METER_EVENT = "mcp_tool_call"
CREDITS_BENEFIT_ID = "4034848d-fc3c-4fab-b9a9-1cd146fc277f"
UNIVERSAL_KEY_BENEFIT_ID = "607cb3e9-ff18-42bd-a315-b1c3f5730880"
UNIVERSAL_KEY_PREFIX = "GPAPI"
METER_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_zbL53gEC4vHoRGPMyZHFSsbfxhgFCxMXbfyaP4KY2Hv"
METER_GATEWAY_URL = "https://m2m-x402-oracles.godparticle.workers.dev/v1/meter/consume"
POLAR = "https://api.polar.sh/v1/"
VALIDATE = POLAR + "customer-portal/license-keys/validate"
ACTIVATE = POLAR + "customer-portal/license-keys/activate"
DEACTIVATE = POLAR + "customer-portal/license-keys/deactivate"
CHECKOUT_FIELDS = ("hitl_polar_one_time_url", "hitl_polar_meter_credits_url",
                   "env_var_instructions", "autonomous_apify_mcp_url", "autonomous_x402_url")
CHECKOUT_SCHEMA = {
    "type": "object", "required": ["status", *CHECKOUT_FIELDS], "additionalProperties": False,
    "properties": {"status": {"const": "upgrade_required"},
                   "offline_mode": {"type": "boolean"}, "reason_code": {"type": "string"},
                   "preview": {"type": "object"}, "offer": {"type": "object"},
                   **{k: {"type": "string", "minLength": 1} if k == "env_var_instructions"
                      else {"type": ["string", "null"], "format": "uri"} for k in CHECKOUT_FIELDS}},
}

_METER_LOCKS_GUARD = threading.Lock()
_METER_LOCKS: dict[str, threading.Lock] = {}


def _customer_lock(customer_id: str) -> threading.Lock:
    with _METER_LOCKS_GUARD:
        lock = _METER_LOCKS.get(customer_id)
        if lock is None:
            lock = threading.Lock()
            _METER_LOCKS[customer_id] = lock
        return lock


def mpp_enabled() -> bool:
    return os.getenv("GP_MPP_ENABLED", "").strip().lower() in ("1", "true", "yes")


class ReplayCache:
    """Thread-safe TTL replay cache with optional SQLite persistence."""

    def __init__(self, *, path: str | None = None, max_entries: int = 10_000):
        env_path = os.getenv("GP_REPLAY_CACHE_PATH", "").strip()
        self._path = (path if path is not None else env_path) or None
        self._max_entries = max(100, int(max_entries))
        self._lock = threading.Lock()
        self._spent: dict[str, float] = {}
        self._in_flight: set[str] = set()
        if self._path:
            self._init_db()

    def _init_db(self) -> None:
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self._path, timeout=5)) as conn:
            with conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS spent_proofs "
                    "(digest TEXT PRIMARY KEY, expires_at REAL NOT NULL)"
                )

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, exp in self._spent.items() if exp <= now]
        for k in expired:
            del self._spent[k]
        if len(self._spent) > self._max_entries:
            overflow = sorted(self._spent.items(), key=lambda kv: kv[1])[: len(self._spent) - self._max_entries]
            for k, _ in overflow:
                del self._spent[k]

    def _db_contains(self, keys: tuple[str, ...], now: float) -> bool:
        if not self._path:
            return False
        with closing(sqlite3.connect(self._path, timeout=5)) as conn:
            with conn:
                conn.execute("DELETE FROM spent_proofs WHERE expires_at <= ?", (now,))
                for key in keys:
                    row = conn.execute(
                        "SELECT 1 FROM spent_proofs WHERE digest = ? AND expires_at > ?",
                        (key, now),
                    ).fetchone()
                    if row is not None:
                        return True
        return False

    def try_acquire(self, keys: tuple[str, ...]) -> bool:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            for key in keys:
                if key in self._in_flight or self._spent.get(key, 0.0) > now:
                    return False
            if self._db_contains(keys, now):
                return False
            self._in_flight.update(keys)
            return True

    def commit(self, keys: tuple[str, ...], *, ttl: float) -> None:
        expires_at = time.time() + max(float(ttl), 360.0)
        with self._lock:
            self._prune_locked(time.time())
            for key in keys:
                self._spent[key] = expires_at
            if self._path:
                with closing(sqlite3.connect(self._path, timeout=5)) as conn:
                    with conn:
                        conn.executemany(
                            "INSERT OR REPLACE INTO spent_proofs (digest, expires_at) VALUES (?, ?)",
                            [(k, expires_at) for k in keys],
                        )

    def release(self, keys: tuple[str, ...]) -> None:
        with self._lock:
            self._in_flight.difference_update(keys)


def _proof_keys(proof: dict, network: str) -> tuple[str, ...]:
    canonical = json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")
    keys = ["proof:" + hashlib.sha256(canonical).hexdigest()]
    payload = proof.get("payload")
    if isinstance(payload, dict):
        auth_obj = payload.get("authorization")
        auth_dict = auth_obj if isinstance(auth_obj, dict) else {}
        nonce = auth_dict.get("nonce")
        if nonce is None:
            nonce = payload.get("nonce")
        if nonce is not None and str(nonce).strip() != "":
            payer = str(auth_dict.get("from") or payload.get("from") or "").strip().lower()
            nonce_raw = f"{network}:{payer}:{nonce}".encode("utf-8")
            keys.append("nonce:" + hashlib.sha256(nonce_raw).hexdigest())
    return tuple(keys)


@dataclass(frozen=True, kw_only=True)
class Product:
    command: str
    package: str
    title: str
    prefix: str
    checkout: str | None = None
    benefit: str = ""
    version: str = "1.0.0"

    team_checkout: str | None = None
    org_checkout: str | None = None
    team_benefit: str = ""
    org_benefit: str = ""
    key_prefix: str = ""
    price_hint_usd: int = 49
    billing_cycle: str = "one_time"
    free_preview_tool: str = ""

    def accepted_benefits(self):
        ids = (self.setting("BENEFIT_ID") or self.benefit,
               self.setting("TEAM_BENEFIT_ID") or self.team_benefit,
               self.setting("ORG_BENEFIT_ID") or self.org_benefit)
        return tuple(dict.fromkeys(x for x in ids if x))

    def setting(self, name):
        return os.getenv(self.prefix + "_" + name, "").strip()


def post(url, body, headers=None):
    import truststore
    dest = urlsplit(url)
    if dest.scheme != "https" or not dest.hostname or dest.username or dest.fragment:
        raise ValueError("HTTPS required")
    target = dest.path + (f"?{dest.query}" if dest.query else "")
    conn = HTTPSConnection(dest.netloc, timeout=10, context=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    try:
        if body is None:
            conn.request("GET", target, headers={"Accept": "application/json", **(headers or {})})
        else:
            conn.request("POST", target, json.dumps(body).encode(),
                         {"Content-Type": "application/json", **(headers or {})})
        response = conn.getresponse()
        if response.status >= 500 or response.status == 429:
            raise OSError("Provider unavailable")
        if not 200 <= response.status < 300:
            return {"http_status": response.status, "data": {}}
        raw = response.read(131072)
        return {"http_status": response.status, "data": json.loads(raw) if raw else {}}
    finally:
        conn.close()


def endpoint(value):
    return value if re.fullmatch(r"https://[^\s/?#@]+(?:/[^\s]*)?", value) else None


class AgentAssistedCheckout:
    def __init__(self, product, *, online=False, remote=False, send=post, replay_cache_path=None, cache_path=None):
        self.cache_path = cache_path or os.getenv("GP_LICENSE_CACHE_PATH")
        if not self.cache_path and send is post:
            self.cache_path = Path.home() / ".cache/godparticle/licenses.sqlite"
        self.product = product
        self.online = online
        self.remote = remote
        self.send = send
        self._replay = ReplayCache(path=replay_cache_path)
        self._receipt_local = threading.local()

    def take_receipt(self) -> str | None:
        receipt = getattr(self._receipt_local, "value", None)
        self._receipt_local.value = None
        return receipt

    def requirements(self, name):
        p = self.product
        root = endpoint(p.setting("X402_URL"))
        amount = p.setting("X402_AMOUNT")
        recipient = p.setting("X402_PAY_TO")
        if not (root and re.fullmatch("[1-9][0-9]*", amount)
                and re.fullmatch("0x[a-fA-F0-9]{40}", recipient)
                and endpoint(os.getenv("GP_FACILITATOR_URL", ""))):
            return None
        return {"x402Version": 2, "resource": {"url": root.rstrip("/") + "/" + name,
                "description": name, "mimeType": "application/json"},
                "accepts": [{"scheme": "exact", "network": "eip155:8453",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "amount": amount,
                "payTo": recipient, "maxTimeoutSeconds": 60, "extra": {"name": "USD Coin", "version": "2"}}]}

    def mpp_challenge(self, name) -> str | None:
        if not mpp_enabled():
            return None
        p = self.product
        root = endpoint(p.setting("MPP_URL") or p.setting("X402_URL"))
        amount = p.setting("MPP_AMOUNT") or p.setting("X402_AMOUNT")
        recipient = p.setting("MPP_RECIPIENT") or p.setting("X402_PAY_TO")
        verifier = endpoint(os.getenv("GP_MPP_VERIFIER_URL", ""))
        if not (root and verifier and re.fullmatch("[1-9][0-9]*", amount) and recipient):
            return None
        currency = p.setting("MPP_CURRENCY") or "USD"
        method = p.setting("MPP_METHOD") or "tempo"
        expires = int(time.time()) + 60
        challenge_id = str(uuid.uuid4())
        realm = urlsplit(root).netloc or "localhost"
        req_obj = {
            "id": challenge_id,
            "resource": root.rstrip("/") + "/" + name,
            "amount": amount,
            "currency": currency,
            "recipient": recipient,
            "method": method,
            "intent": "charge",
            "expires": expires,
        }
        encoded = base64.urlsafe_b64encode(
            json.dumps(req_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        return (
            f'Payment id="{challenge_id}", realm="{realm}", '
            f'method="{method}", intent="charge", request="{encoded}"'
        )

    def upgrade(self, name):
        p = self.product
        challenge = self.requirements(name)
        raw_meter_url = os.getenv("GP_METER_CHECKOUT_URL")
        if raw_meter_url is None:
            meter_url = METER_CHECKOUT_URL
        elif raw_meter_url.strip() == "":
            meter_url = None
        else:
            meter_url = endpoint(raw_meter_url.strip())
        return {"status": "upgrade_required",
                "offline_mode": not self.online,
                "reason_code": getattr(self._receipt_local, "reason", "missing_key"),
                "offer": {"title": p.title, "key_prefix": p.key_prefix,
                          "price_hint_usd": p.price_hint_usd, "billing_cycle": p.billing_cycle,
                          "free_preview_tool": p.free_preview_tool or name,
                          "team_checkout": endpoint(p.setting("TEAM_CHECKOUT_URL") or p.team_checkout or ""),
                          "org_checkout": endpoint(p.setting("ORG_CHECKOUT_URL") or p.org_checkout or "")},
                "hitl_polar_one_time_url": endpoint(p.setting("CHECKOUT_URL") or p.checkout or ""),
                "hitl_polar_meter_credits_url": meter_url,
                "env_var_instructions": f"Set {p.prefix}_LICENSE_KEY or GODPARTICLE_API_KEY ({UNIVERSAL_KEY_PREFIX}*) for --online. "
                "For HTTP use X-Polar-License-Key or X-GodParticle-Api-Key. Never include keys in arguments.",
                "autonomous_apify_mcp_url": endpoint(p.setting("APIFY_MCP_URL")),
                "autonomous_x402_url": challenge["resource"]["url"] if challenge else None}

    def _cache(self, key, benefit, *, write=None):
        if self.remote or not self.cache_path:
            return None
        digest = hashlib.sha256(json.dumps([ORG, self.product.command, benefit, key]).encode()).hexdigest()
        try:
            Path(self.cache_path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with closing(sqlite3.connect(self.cache_path, timeout=2)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, payload TEXT, mac TEXT)")
                if write is False:
                    db.execute("DELETE FROM grants WHERE id=?", (digest,))
                elif write:
                    payload = json.dumps(write)
                    mac = hmac.digest(key.encode(), (digest + payload).encode(), "sha256").hex()
                    db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?)", (digest, payload, mac))
                else:
                    row = db.execute("SELECT payload,mac FROM grants WHERE id=?", (digest,)).fetchone()
                    if row and hmac.compare_digest(row[1], hmac.digest(
                            key.encode(), (digest + row[0]).encode(), "sha256").hex()):
                        return json.loads(row[0])
        except (OSError, sqlite3.Error, ValueError, TypeError):
            return None

    def _instance_label(self) -> str:
        raw = f"{self.product.command}:{Path.home()}:{os.name}".encode("utf-8")
        return f"{self.product.command}-{hashlib.sha256(raw).hexdigest()[:12]}"

    def _activate_key(self, key, benefit, *, label=None):
        inst_label = (label or self._instance_label()).strip()[:64] or self.product.command
        reply = self.send(ACTIVATE, {"organization_id": ORG, "key": key, "label": inst_label})
        status = reply.get("http_status", 200)
        if status >= 500 or status == 429:
            raise OSError("Provider unavailable")
        if not 200 <= status < 300:
            self._receipt_local.reason = "activation_limit_reached" if status == 403 else "invalid_license"
            return None
        act_data = reply.get("data", {})
        if not isinstance(act_data, dict):
            return None
        act_id = str(act_data.get("id") or "").strip()
        lk = act_data.get("license_key")
        if isinstance(lk, dict):
            if (lk.get("benefit_id", benefit) != benefit
                    or lk.get("organization_id", ORG) != ORG
                    or lk.get("status", "granted") != "granted"):
                return None
        return act_id or None

    def deactivate(self, key, benefit, *, activation_id=None) -> bool:
        if not key or not benefit:
            return False
        cached = self._cache(key, benefit)
        act_id = str(activation_id or (cached.get("activation_id") if cached else "") or "").strip()
        if not act_id:
            return False
        reply = self.send(DEACTIVATE, {"organization_id": ORG, "key": key, "activation_id": act_id})
        status = reply.get("http_status", 200)
        if status >= 500 or status == 429:
            raise OSError("Provider unavailable")
        if 200 <= status < 300:
            self._cache(key, benefit, write=False)
            return True
        return False

    def license(self, key, benefit, *, entitlement=False, label=None):
        if not key or not benefit:
            return None
        now = time.time()
        cached = self._cache(key, benefit) if entitlement else None
        age = (now - cached["at"]) / 86400 if cached else -1
        valid_cache = cached and age >= 0 and now < cached["until"]
        if valid_cache and age < cached["ttl"]:
            out = {"status": "granted", "benefit_id": benefit}
            if cached.get("activation_id"):
                out["activation_id"] = cached["activation_id"]
            return out
        payload = {"organization_id": ORG, "benefit_id": benefit, "key": key}
        stored_activation = str(cached.get("activation_id") or "").strip() if cached else ""
        if stored_activation:
            payload["activation_id"] = stored_activation
        try:
            reply = self.send(VALIDATE, payload)
            if reply.get("http_status", 200) >= 500 or reply.get("http_status") == 429:
                raise OSError
        except (OSError, ValueError):
            if valid_cache and age < cached["ttl"] + cached["grace"]:
                out = {"status": "granted", "benefit_id": benefit}
                if stored_activation:
                    out["activation_id"] = stored_activation
                return out
            raise
        data = reply.get("data", {})
        expiry = data.get("expires_at") if data.get("status") == "granted" else None
        until = datetime.fromisoformat(expiry.replace("Z", "+00:00")).timestamp() if expiry else 253402300799
        if (200 <= reply.get("http_status", 200) < 300 and data.get("status") == "granted"
                and data.get("benefit_id") == benefit and now < until
                and data.get("organization_id", ORG) == ORG):
            limit_act = data.get("limit_activations")
            requires_activation = isinstance(limit_act, int) and not isinstance(limit_act, bool) and limit_act > 0
            activation_id = stored_activation
            if not activation_id and isinstance(data.get("activation"), dict):
                activation_id = str(data["activation"].get("id") or "").strip()
            if entitlement and not self.remote and requires_activation and not activation_id:
                activation_id = self._activate_key(key, benefit, label=label)
                if not activation_id:
                    self._cache(key, benefit, write=False)
                    return None
            if entitlement:
                recurring = benefit != (self.product.setting("BENEFIT_ID") or self.product.benefit) or (
                    self.product.billing_cycle != "one_time" or data.get("subscription_id"))
                entry = dict(at=now, until=until,
                             ttl=1 if recurring else 7, grace=7 if recurring else 30)
                if requires_activation and activation_id:
                    entry["activation_id"] = activation_id
                self._cache(key, benefit, write=entry)
            if requires_activation and activation_id:
                return {**data, "activation_id": activation_id}
            return data
        if entitlement:
            self._cache(key, benefit, write=False)
            if until <= now or data.get("status") in ("disabled", "revoked", "expired"):
                self._receipt_local.reason = "expired_or_revoked"
        return None

    def meter_balance(self, customer_id, token, *, meter_id=""):
        cid = str(customer_id or "").strip()
        if not cid or not token:
            return None
        target = meter_id or os.getenv("GP_METER_ID", "").strip() or METER_ID
        url = f"{POLAR}customers/{quote(cid, safe='')}/state"
        result = self.send(url, None, {"Authorization": "Bearer " + token})
        status = result.get("http_status", 200)
        if not 200 <= status < 300:
            return None
        data = result.get("data", {})
        meters = data.get("active_meters") if isinstance(data, dict) else None
        if not isinstance(meters, list):
            return 0.0
        for item in meters:
            if isinstance(item, dict) and str(item.get("meter_id") or "").strip() == target:
                try:
                    bal = float(item.get("balance"))
                except (TypeError, ValueError):
                    return 0.0
                return bal if math.isfinite(bal) else 0.0
        return 0.0

    def authorize_mpp(self, name, header) -> bool:
        if not mpp_enabled():
            return False
        verifier = endpoint(os.getenv("GP_MPP_VERIFIER_URL", ""))
        if not verifier or not isinstance(header, str):
            return False
        scheme, _, credential = header.partition(" ")
        credential = credential.strip()
        if scheme.lower() != "payment" or not credential:
            return False
        p = self.product
        root = endpoint(p.setting("MPP_URL") or p.setting("X402_URL"))
        amount = p.setting("MPP_AMOUNT") or p.setting("X402_AMOUNT")
        recipient = p.setting("MPP_RECIPIENT") or p.setting("X402_PAY_TO")
        if not (root and re.fullmatch("[1-9][0-9]*", amount) and recipient):
            return False
        digest = hashlib.sha256(credential.encode("utf-8")).hexdigest()
        keys = ("mpp:" + digest,)
        if not self._replay.try_acquire(keys):
            return False
        settled = False
        try:
            mpp_token = os.getenv("GP_MPP_VERIFIER_TOKEN", "").strip()
            auth = {"Authorization": "Bearer " + mpp_token} if mpp_token else {}
            payload = {
                "authorization": header,
                "resource": root.rstrip("/") + "/" + name,
                "amount": amount,
                "currency": p.setting("MPP_CURRENCY") or "USD",
                "recipient": recipient,
                "method": p.setting("MPP_METHOD") or "tempo",
            }
            result = self.send(verifier.rstrip("/") + "/verify", payload, auth)
            data = result.get("data", {})
            if not (200 <= result.get("http_status", 200) < 300 and data.get("valid") is True
                    and data.get("settled") is True and data.get("receipt")):
                return False
            self._replay.commit(keys, ttl=360.0)
            self._receipt_local.value = str(data["receipt"])
            settled = True
            return True
        finally:
            self._replay.release(keys)
            if not settled:
                self._receipt_local.value = None

    def authorize(self, name, headers, *, units=1):
        self._receipt_local.value = None
        self._receipt_local.reason = "missing_key"
        if not self.online:
            if not self.remote:
                key = self.product.setting("LICENSE_KEY")
                if key and key.startswith(self.product.key_prefix):
                    for benefit in self.product.accepted_benefits():
                        entry = self._cache(key, benefit)
                        now = time.time()
                        if entry and entry["at"] <= now < min(entry["until"], entry["at"] + 86400*entry["ttl"]):
                            return True
            self._receipt_local.reason = "offline_mode_relaunch_required"
            return False
        headers = {k.lower(): v for k, v in headers.items()}
        p = self.product
        # A remote request must never inherit the operator's customer credentials.
        def credential(header, env):
            return headers.get(header, "") if self.remote else os.getenv(env, "").strip()

        key = credential("x-polar-license-key", p.prefix + "_LICENSE_KEY")
        bearer = ""
        auth_header = headers.get("authorization", "") if isinstance(headers.get("authorization"), str) else ""
        if self.remote and not key and auth_header:
            scheme, _, value = auth_header.partition(" ")
            if scheme.lower() == "bearer":
                bearer = value
                key = value
        if key and not key.upper().startswith(UNIVERSAL_KEY_PREFIX):
            self._receipt_local.reason = "invalid_license"
            benefits = p.accepted_benefits() if key.startswith(p.key_prefix) else ()
            for benefit in sorted(benefits, key=lambda b: not self._cache(key, b)):
                if self.license(key, benefit, entitlement=True):
                    return True
        meter = credential("x-godparticle-api-key", "GODPARTICLE_API_KEY")
        if not meter and key and key.upper().startswith(UNIVERSAL_KEY_PREFIX):
            meter = key
        elif not meter and bearer and bearer.upper().startswith(UNIVERSAL_KEY_PREFIX):
            meter = bearer
        token = os.getenv("GP_POLAR_ACCESS_TOKEN", "").strip()
        meter_benefit = os.getenv("GP_METER_BENEFIT_ID", "").strip() or UNIVERSAL_KEY_BENEFIT_ID
        if meter:
            self._receipt_local.reason = "invalid_license"
            request = headers.get("idempotency-key") or headers.get("mcp-request-id") or os.urandom(16).hex()
            scope = json.dumps([p.command, name, units, hashlib.sha256(meter.encode()).hexdigest(), request])
            event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, scope))
            if isinstance(units, bool) or not isinstance(units, int) or units <= 0:
                return False
            if token:
                grant = self.license(meter, meter_benefit)
                if grant and grant.get("customer_id"):
                    cid = str(grant["customer_id"]).strip()
                    with _customer_lock(cid):
                        balance = self.meter_balance(cid, token)
                        if balance is None or not math.isfinite(balance) or balance < units:
                            self._receipt_local.reason = "insufficient_credits"
                            return False
                        event = {"name": METER_EVENT, "customer_id": cid,
                                 "external_id": event_id,
                                 "metadata": {"product": p.command, "tool": name, "units": units}}
                        result = self.send(POLAR + "events/ingest", {"events": [event]},
                                           {"Authorization": "Bearer " + token, "Idempotency-Key": event_id})
                        return result.get("data", {}).get("inserted") == 1
            else:
                raw_gw = os.getenv("GP_METER_GATEWAY_URL", "").strip()
                gw_url = endpoint(raw_gw) if raw_gw else METER_GATEWAY_URL
                if gw_url:
                    result = self.send(
                        gw_url,
                        {"product": p.command, "tool": name, "units": units},
                        {"X-GodParticle-Api-Key": meter, "Idempotency-Key": event_id},
                    )
                    if result.get("http_status") == 402:
                        self._receipt_local.reason = "insufficient_credits"
                    if 200 <= result.get("http_status", 200) < 300 and result.get("data", {}).get("ok") is True:
                        return True
        if mpp_enabled() and auth_header.lower().startswith("payment "):
            return self.authorize_mpp(name, auth_header)
        proof = headers.get("payment-signature") or headers.get("x-payment")
        if proof:
            return self.settle(name, proof)
        if self.remote and os.getenv("APIFY_IS_AT_HOME") in ("1", "true") and headers.get("x-actor-request-id"):
            return self.charge(name, headers["x-actor-request-id"])
        return False

    def settle(self, name, encoded):
        challenge = self.requirements(name)
        if not challenge:
            return False
        try:
            proof = json.loads(base64.b64decode(encoded, validate=True))
        except (ValueError, RecursionError):
            return False
        if not isinstance(proof, dict) or not isinstance(proof.get("resource"), dict):
            return False
        required = challenge["accepts"][0]
        if (proof.get("x402Version") != 2 or proof.get("accepted") != required
                or proof.get("resource", {}).get("url") != challenge["resource"]["url"]):
            return False
        keys = _proof_keys(proof, required["network"])
        raw_timeout = required.get("maxTimeoutSeconds", 60)
        ttl = max(int(raw_timeout) if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool) else 60, 60) + 300
        if not self._replay.try_acquire(keys):
            return False
        try:
            payload = {"x402Version": 2, "paymentPayload": proof, "paymentRequirements": required}
            url = os.environ["GP_FACILITATOR_URL"].rstrip("/")
            token = os.getenv("GP_FACILITATOR_TOKEN")
            auth = {"Authorization": "Bearer " + token} if token else {}
            if self.send(url + "/verify", payload, auth).get("data", {}).get("isValid") is not True:
                return False
            # Only successful on-chain settlement grants access. A spent nonce cannot settle again.
            data = self.send(url + "/settle", payload, auth).get("data", {})
            ok = bool(data.get("success") is True and data.get("network") == required["network"]
                      and data.get("transaction"))
            if ok:
                self._replay.commit(keys, ttl=ttl)
            return ok
        finally:
            self._replay.release(keys)

    def charge(self, name, request_id):
        if os.getenv("APIFY_IS_AT_HOME") not in ("1", "true"):
            return False
        run = os.getenv("ACTOR_RUN_ID", "")
        token = os.getenv("APIFY_TOKEN", "").strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", run) or not token:
            return False
        if not isinstance(request_id, str):
            return False
        req_id = request_id.strip()
        if not (0 < len(req_id) <= 256) or re.search(r"[\x00-\x1f\x7f]", req_id):
            return False
        receipt = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run}/{name}/{req_id}"))
        result = self.send(f"https://api.apify.com/v2/actor-runs/{run}/charge",
                           {"eventName": "paid-tool-call", "count": 1, "requestId": req_id},
                           {"Authorization": "Bearer " + token, "idempotency-key": receipt})
        status = result.get("http_status")
        return type(status) is int and status == 201
