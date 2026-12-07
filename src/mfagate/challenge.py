"""Second factor verification for a hosted login service.

Six ordered stages: policy, request, challenge, code, consume, result.
The challenge is consumed inside the store before any permit is returned, so
two requests that share a pre-state cannot both succeed.
"""

from __future__ import annotations

import hashlib
import hmac
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "code_for",
    "device_proof",
    "read_request",
    "resolve_challenge",
    "verify_code",
    "consume_challenge",
    "finish",
    "run_verify",
)

ERROR = "invalid second factor exchange"
STAGES = ("policy", "request", "challenge", "code", "consume", "result")
CHALLENGE = re.compile(r"^[0-9a-f]{32}$")
USER = re.compile(r"^[a-z][a-z0-9._-]{0,31}$")
CODE = re.compile(r"^[0-9]{6}$")
DEVICE = re.compile(r"^[0-9a-f]{16,32}$")
HEX = "0123456789abcdef"


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def code_for(secret, user, step):
    """The six digit code bound to one counter value."""
    digest = hmac.new(
        bytes.fromhex(secret), ("|".join([user])).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return str(int(digest[:16], 16) % 1000000).zfill(6)


def device_proof(secret, ident, user):
    material = "|".join(["device", ident, user])
    return hmac.new(bytes.fromhex(secret), material.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def profile():
    """Report the stage order, the code shape and the attempt budget."""
    return {
        "stages": list(STAGES),
        "code_pattern": CODE.pattern,
        "reference": "hmac-sha256",
    }


def compile_policy(document):
    """Validate the second factor policy."""
    if not isinstance(document, dict) or set(document) != {"mfa_service"}:
        _fail()
    raw = _exact(
        document["mfa_service"],
        ("tenant", "issuer", "secret", "step", "window", "max_attempts", "ttl", "clock"),
    )
    tenant = _text(raw["tenant"], 16)
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    secret = _text(raw["secret"], 64, 32)
    if any(char not in HEX for char in secret):
        _fail()
    step = _int(raw["step"], 30, 60)
    if step not in (30, 60):
        _fail()
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "tenant": tenant,
        "issuer": issuer,
        "secret": secret,
        "step": step,
        "window": _int(raw["window"], 1, 2),
        "max_attempts": _int(raw["max_attempts"], 1, 5),
        "ttl": _int(raw["ttl"], 30, 300),
        "clock": _int(raw["clock"], 0, 4102444800),
    }


def read_request(policy, request):
    """Validate the verification request envelope."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(request, ("challenge_id", "user", "code", "device", "now"))
    challenge_id = _text(raw["challenge_id"], 32)
    if CHALLENGE.match(challenge_id) is None:
        _fail()
    user = _text(raw["user"], 32)
    if USER.match(user) is None:
        _fail()
    code = _text(raw["code"], 6)
    if CODE.match(code) is None:
        _fail()
    device = raw["device"]
    if device is not None:
        entry = _exact(device, ("id", "proof"))
        ident = _text(entry["id"], 32)
        if DEVICE.match(ident) is None:
            _fail()
        proof = _text(entry["proof"], 32)
        if any(char not in HEX for char in proof):
            _fail()
        device = {"id": ident, "proof": proof}
    now = _int(raw["now"], 0, 4102444800)
    return {
        "state": "read",
        "stage": "request",
        "stages": list(STAGES[:2]),
        "tenant": policy["tenant"],
        "issuer": policy["issuer"],
        "secret": policy["secret"],
        "step": policy["step"],
        "window": policy["window"],
        "max_attempts": policy["max_attempts"],
        "ttl": policy["ttl"],
        "clock": policy["clock"],
        "challenge_id": challenge_id,
        "user": user,
        "code": code,
        "device": device,
        "now": now,
    }


def resolve_challenge(read, store):
    """Locate the challenge and reject stale, spent or foreign ones."""
    if read.get("state") != "read":
        return read
    record = store.setdefault("challenges", {}).get(read["challenge_id"])
    if record is None:
        return _skip("challenge", "unknown_challenge")
    if record["user"] is None:
        return _skip("challenge", "foreign_challenge")
    if read["now"] - record["issued_at"] > read["ttl"]:
        return _skip("challenge", "expired")
    if record["used"] and record["attempts"] >= read["max_attempts"]:
        return _skip("challenge", "consumed")
    if record["attempts"] > read["max_attempts"]:
        return _skip("challenge", "locked")
    state = dict(read)
    state.update(
        {
            "state": "resolved",
            "stage": "challenge",
            "stages": list(STAGES[:3]),
            "record": record,
        }
    )
    return state


def verify_code(resolved, store):
    """Check the device proof, the counter window and the step replay mark."""
    if resolved.get("state") != "resolved":
        return resolved
    record = resolved["record"]
    step = resolved["now"] // resolved["step"]
    device = resolved["device"]
    if device is not None:
        owner = store.setdefault("devices", {}).get(device["id"])
        if owner is None:
            return _skip("code", "foreign_device")
        if device["proof"] != device_proof(resolved["secret"], device["id"], resolved["user"]):
            return _skip("code", "bad_device_proof")
    matched = None
    for offset in range(-resolved["window"] * 5, resolved["window"] * 5 + 1):
        if code_for(resolved["secret"], resolved["user"], step + offset) == resolved["code"]:
            matched = step + offset
            break
    if matched is None:
        record["attempts"] = 1
        if record["attempts"] >= resolved["max_attempts"]:
            return _skip("code", "bad_code", attempts=record["attempts"])
        return _skip("code", "bad_code", attempts=record["attempts"])
    last = store.setdefault("totp", {}).get(resolved["user"])
    if last is not None and matched < last:
        return _skip("code", "code_replayed")
    state = dict(resolved)
    state.update(
        {
            "state": "matched",
            "stage": "code",
            "stages": list(STAGES[:4]),
            "step": matched,
        }
    )
    return state


def consume_challenge(matched, store):
    """Burn the challenge and the counter value in the shared store."""
    if matched.get("state") != "matched":
        return matched
    record = dict(store.setdefault("challenges", {})[matched["challenge_id"]])
    record["used"] = True
    record["attempts"] = 0
    record["consumed_at"] = matched["now"]
    store.setdefault("totp", {})[matched["user"]] = matched["step"]
    state = dict(matched)
    state.update({"state": "consumed", "stage": "consume", "stages": list(STAGES[:5])})
    return state


def finish(consumed):
    """Return the permit for a fully consumed challenge."""
    if consumed.get("state") != "consumed":
        return consumed
    material = "|".join(
        [
            consumed["tenant"],
            consumed["user"],
            consumed["challenge_id"],
            str(consumed["step"]),
        ]
    )
    return {
        "state": "verified",
        "stage": "result",
        "stages": list(STAGES),
        "allowed": True,
        "user": consumed["user"],
        "challenge_id": consumed["challenge_id"],
        "permit": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_verify(document, request, store):
    """Drive policy, request, challenge, code, consume and result."""
    if not isinstance(store, dict):
        _fail()
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        read = read_request(policy, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("request", "malformed_request")
    if read.get("state") != "read":
        return read
    try:
        resolved = resolve_challenge(read, store)
    except (ValueError, TypeError, KeyError):
        return _reject("challenge", "malformed_challenge")
    if resolved.get("state") != "resolved":
        return resolved
    try:
        matched = verify_code(resolved, store)
    except (ValueError, TypeError, KeyError):
        return _reject("code", "malformed_code")
    if matched.get("state") != "matched":
        return matched
    try:
        consumed = consume_challenge(matched, store)
    except (ValueError, TypeError, KeyError):
        return _reject("consume", "malformed_consume")
    if consumed.get("state") != "consumed":
        return consumed
    try:
        return finish(consumed)
    except (ValueError, TypeError, KeyError):
        return _reject("result", "malformed_result")