"""Public acceptance tests for second factor verification."""

from __future__ import annotations

from mfagate import (
    STAGES,
    code_for,
    compile_policy,
    consume_challenge,
    device_proof,
    finish,
    profile,
    read_request,
    resolve_challenge,
    run_verify,
    verify_code,
)

TENANT = "acme"
ISSUER = "https://idp.example"
SECRET = "00112233445566778899aabbccddeeff"
NOW = 1700000000
STEP = 30
SLOT = NOW // STEP
CID = "a1" * 16


def policy(**over):
    raw = {
        "tenant": TENANT,
        "issuer": ISSUER,
        "secret": SECRET,
        "step": STEP,
        "window": 1,
        "max_attempts": 3,
        "ttl": 120,
        "clock": NOW,
    }
    raw.update(over)
    return {"mfa_service": raw}


def request(**over):
    raw = {
        "challenge_id": CID,
        "user": "alice",
        "code": code_for(SECRET, "alice", SLOT),
        "device": None,
        "now": NOW,
    }
    raw.update(over)
    return raw


def entry(user="alice", issued=NOW - 10, attempts=0, used=False, cid=CID):
    return cid, {"user": user, "issued_at": issued, "attempts": attempts, "used": used}


def store(user="alice", issued=NOW - 10, attempts=0, used=False):
    cid, record = entry(user=user, issued=issued, attempts=attempts, used=used)
    return {"challenges": {cid: record}, "devices": {}, "totp": {}}


def test_expiry_boundary_is_closed():
    state = run_verify(policy(), request(), store(issued=NOW - 120))
    assert state["state"] == "skipped"
    assert state["reason"] == "expired"


def test_a_consumed_challenge_cannot_be_reused():
    state = run_verify(policy(), request(), store(used=True))
    assert state["state"] == "skipped"
    assert state["reason"] == "consumed"


def test_lockout_happens_at_the_limit():
    state = run_verify(policy(), request(), store(attempts=3))
    assert state["state"] == "skipped"
    assert state["reason"] == "locked"


def test_challenge_belongs_to_the_requesting_user():
    state = run_verify(policy(), request(), store(user="bob"))
    assert state["state"] == "skipped"
    assert state["reason"] == "foreign_challenge"


def test_device_proof_is_bound_to_its_owner():
    st = store()
    st["devices"]["f0f0f0f0f0f0f0f0"] = "bob"
    borrowed = {
        "id": "f0f0f0f0f0f0f0f0",
        "proof": device_proof(SECRET, "f0f0f0f0f0f0f0f0", "bob"),
    }
    state = run_verify(policy(), request(device=borrowed), st)
    assert state["state"] == "skipped"
    assert state["reason"] == "foreign_device"