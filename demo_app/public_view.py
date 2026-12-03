"""Public (unauthenticated) view helpers: role detection + server-side IP pseudonymization.

nginx strips any client-sent ``X-IDS-Role`` header in every location and sets its own value:
``admin`` only in locations protected by HTTP basic auth, ``public`` everywhere else.
The application treats a missing header, or any value other than exactly ``admin``, as public.

For public requests every IPv4/IPv6 address in JSON responses (and CSV/Parquet exports) is replaced
SERVER-SIDE with a stable pseudonym in 203.0.113.0/24 (RFC 5737 TEST-NET-3). The mapping is
byte-for-byte the same as the browser "record mode" masker in static/app.js
(``ids-record-net3:`` + FNV-1a + MurmurHash3 fmix32 -> 203.0.113.<1..254>), so a public visitor never
receives a real address, even with browser devtools.
"""
from __future__ import annotations

import io
import json
import re
from typing import Any, Iterable

ROLE_HEADER = "x-ids-role"
ADMIN_ROLE = "admin"

_M32 = 0xFFFFFFFF
_OMITTED_RECORD_IP_DIGESTS = frozenset({"5aa460a5:4a8eb57c", "2415a33a:0fa2ce07"})
REDACTED = "[redacted]"

_IPV4_RE = re.compile(r"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$")
_SUB_IPV4_RE = re.compile(r"(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])")
_HHMMSS_RE = re.compile(r"^[0-9]{1,2}:[0-9]{2}:[0-9]{2}$")
_V6_CHARS_RE = re.compile(r"^[0-9a-fA-F:.]+$")
_V6_GROUP_RE = re.compile(r"^[0-9a-fA-F]{1,4}$")

# Same token grammar as app.js _COMBINED_IP_TOKEN_RE (IPv4-suffixed IPv6 | IPv6 | IPv4)
COMBINED_IP_TOKEN_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{0,4}:){2,6}[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])"
    r"|(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9A-Za-z:])"
    r"|(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9.])"
)
# Dash-form IPv4 inside slugs/ids (e.g. sensor id "203-0-113-42" derived from a name "203.0.113.42").
# Longer dash-digit chains (date-like "2026-12-01-05-30") are left alone.
_DASH_IP_RE = re.compile(
    r"(?<![0-9])(?<![0-9]-)([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})(?![0-9])(?!-[0-9])"
)

_fake_cache: dict[str, str] = {}


# ----------------------------------------------------------------------------- role
def is_admin_header_values(values: Iterable[str]) -> bool:
    vals = list(values)
    return len(vals) == 1 and vals[0] == ADMIN_ROLE


def is_admin_request(request: Any) -> bool:
    return is_admin_header_values(request.headers.getlist(ROLE_HEADER))


def is_admin_scope(scope: dict) -> bool:
    vals = [v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == ROLE_HEADER.encode()]
    return is_admin_header_values(vals)


# ----------------------------------------------------------------------------- hashing (== app.js)
def _fnv_fmix32(text: str) -> int:
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch)
        h = (h * 0x01000193) & _M32
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _M32
    h ^= h >> 16
    return h & _M32


def _omit_digest(salt: str, v4_canon: str) -> str:
    return f"{_fnv_fmix32(f'{salt}|v4:{v4_canon}'):08x}"


def _parse_ipv4_octets(s: str) -> list[int] | None:
    m = _IPV4_RE.match(s)
    if not m:
        return None
    octs = [int(g) for g in m.groups()]
    if any(n < 0 or n > 255 for n in octs):
        return None
    return octs


def _canonicalize_ipv6(raw: str) -> str | None:
    s = raw
    if ":" not in s or not _V6_CHARS_RE.match(s):
        return None
    if _HHMMSS_RE.match(s):
        return None
    last_colon = s.rfind(":")
    if last_colon != -1 and s.find(".", last_colon) != -1:
        octs = _parse_ipv4_octets(s[last_colon + 1 :])
        if not octs:
            return None
        prefix = s[:last_colon].lower()
        if prefix in ("::ffff", "0:0:0:0:0:ffff"):
            if octs[0] == 203 and octs[1] == 0 and octs[2] == 113:
                return f"passthru:203.0.113.{octs[3]}"
            return "v4:" + ".".join(str(o) for o in octs)
        hi = format((octs[0] << 8) | octs[1], "x")
        lo = format((octs[2] << 8) | octs[3], "x")
        s = f"{s[:last_colon]}:{hi}:{lo}"
    dbl = s.split("::")
    if len(dbl) > 2:
        return None
    left = dbl[0].split(":") if dbl[0] else []
    right = dbl[1].split(":") if len(dbl) == 2 and dbl[1] else []
    if len(dbl) == 1 and len(left) != 8:
        return None
    if len(dbl) == 2 and len(left) + len(right) > 7:
        return None
    if not all(_V6_GROUP_RE.match(g) for g in left) or not all(_V6_GROUP_RE.match(g) for g in right):
        return None
    full = left + ["0"] * (8 - len(left) - len(right)) + right if len(dbl) == 2 else left
    if len(full) != 8:
        return None
    return "v6:" + ":".join(g.lower().rjust(4, "0") for g in full)


def _should_omit(v4_canon: str) -> bool:
    return f"{_omit_digest('ids-omit-a', v4_canon)}:{_omit_digest('ids-omit-b', v4_canon)}" in _OMITTED_RECORD_IP_DIGESTS


def _fake_from_key(key: str) -> str:
    if key.startswith("passthru:"):
        return key[len("passthru:") :]
    hit = _fake_cache.get(key)
    if hit:
        return hit
    fake = f"203.0.113.{(_fnv_fmix32(f'ids-record-net3:{key}') % 254) + 1}"
    if len(_fake_cache) < 100_000:
        _fake_cache[key] = fake
    return fake


def pseudonymize_ip(raw: str) -> str:
    """Map one IP token to its stable 203.0.113.x pseudonym (non-IP input is returned unchanged)."""
    s = str(raw or "").strip()
    if not s:
        return s
    octs = _parse_ipv4_octets(s)
    if octs:
        v4 = ".".join(str(o) for o in octs)
        if _should_omit(v4):
            return REDACTED
        if octs[0] == 203 and octs[1] == 0 and octs[2] == 113:
            return f"203.0.113.{octs[3]}"
        return _fake_from_key(f"v4:{v4}")
    key = _canonicalize_ipv6(s)
    if key:
        if key.startswith("v4:") and _should_omit(key[3:]):
            return REDACTED
        return _fake_from_key(key)
    return s


def _dash_sub(m: re.Match) -> str:
    octs = _parse_ipv4_octets(".".join(m.groups()))
    if not octs:
        return m.group(0)
    mapped = pseudonymize_ip(".".join(str(o) for o in octs))
    if mapped == REDACTED:
        return "redacted"
    return mapped.replace(".", "-")


def _token_sub(m: re.Match) -> str:
    tok = m.group(0)
    mapped = pseudonymize_ip(tok)
    if mapped != tok:
        return mapped
    if "." in tok:
        return _SUB_IPV4_RE.sub(lambda sm: pseudonymize_ip(sm.group(0)), tok)
    return tok


def pseudonymize_text(text: str) -> str:
    if not text:
        return text
    out = _DASH_IP_RE.sub(_dash_sub, text)
    return COMBINED_IP_TOKEN_RE.sub(_token_sub, out)


def pseudonymize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return pseudonymize_text(obj)
    if isinstance(obj, list):
        return [pseudonymize_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return [pseudonymize_obj(v) for v in obj]
    if isinstance(obj, dict):
        out: dict = {}
        for k, v in obj.items():
            nk = pseudonymize_text(k) if isinstance(k, str) else k
            if nk in out:  # two real IPs collapsed onto one pseudonym -> keep both entries
                n = 2
                while f"{nk}#{n}" in out:
                    n += 1
                nk = f"{nk}#{n}"
            out[nk] = pseudonymize_obj(v)
        return out
    return obj


def pseudonymize_json_bytes(body: bytes) -> bytes:
    if not body:
        return body
    try:
        data = json.loads(body)
    except Exception:
        # Not parseable JSON: fall back to plain-text token replacement (never pass raw IPs through).
        return pseudonymize_text(body.decode("utf-8", errors="replace")).encode("utf-8")
    return json.dumps(pseudonymize_obj(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pseudonymize_export(payload: bytes, media_type: str, fmt: str) -> bytes:
    if fmt == "parquet":
        import pandas as pd

        df = pd.read_parquet(io.BytesIO(payload))
        df.columns = [pseudonymize_text(c) if isinstance(c, str) else c for c in df.columns]
        for col in df.columns:
            if df[col].dtype == object or str(df[col].dtype).startswith("string"):
                df[col] = df[col].map(lambda v: pseudonymize_text(v) if isinstance(v, str) else v)
        buf = io.BytesIO()
        df.to_parquet(buf, index=False)
        return buf.getvalue()
    return pseudonymize_text(payload.decode("utf-8", errors="replace")).encode("utf-8")


def find_ip_tokens_outside_testnet3(text: str) -> list[str]:
    """Return IP tokens in *text* that are NOT in 203.0.113.0/24 (used by verify_all)."""
    bad: list[str] = []
    for m in COMBINED_IP_TOKEN_RE.finditer(text):
        tok = m.group(0)
        octs = _parse_ipv4_octets(tok)
        if octs:
            if not (octs[0] == 203 and octs[1] == 0 and octs[2] == 113):
                bad.append(tok)
            continue
        if _canonicalize_ipv6(tok):
            bad.append(tok)
            continue
        for sm in _SUB_IPV4_RE.finditer(tok):
            socts = _parse_ipv4_octets(sm.group(0))
            if socts and not (socts[0] == 203 and socts[1] == 0 and socts[2] == 113):
                bad.append(sm.group(0))
    return bad


class PublicPseudonymizeMiddleware:
    """Pure-ASGI middleware: for non-admin requests, rewrite JSON response bodies with pseudonymized IPs."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or is_admin_scope(scope):
            await self.app(scope, receive, send)
            return

        start_msg: dict | None = None
        buffering = False
        chunks: list[bytes] = []

        async def _send(message: dict) -> None:
            nonlocal start_msg, buffering
            mtype = message.get("type")
            if mtype == "http.response.start":
                headers = message.get("headers", [])
                ctype = ""
                for k, v in headers:
                    if k.lower() == b"content-type":
                        ctype = v.decode("latin-1").lower()
                        break
                if "json" in ctype:
                    buffering = True
                    start_msg = message
                    return
                await send(message)
                return
            if mtype == "http.response.body" and buffering:
                chunks.append(message.get("body", b""))
                if message.get("more_body", False):
                    return
                new_body = pseudonymize_json_bytes(b"".join(chunks))
                assert start_msg is not None
                hdrs = [(k, v) for k, v in start_msg.get("headers", []) if k.lower() != b"content-length"]
                hdrs.append((b"content-length", str(len(new_body)).encode("latin-1")))
                hdrs.append((b"x-ids-view", b"public-pseudonymized"))
                await send({**start_msg, "headers": hdrs})
                await send({"type": "http.response.body", "body": new_body, "more_body": False})
                return
            await send(message)

        await self.app(scope, receive, _send)
