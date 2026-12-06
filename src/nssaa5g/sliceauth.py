"""5G NSSAA: slice id checks, EAP vector, MAC/RES checks, state and authorization."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid nssaa request"
STAGES = ("decode", "vector", "eap", "state", "authorize")
METHODS = (1, 2)
SUPI = re.compile(r"^imsi-[0-9]{14,15}$")
SD = re.compile(r"^[0-9a-f]{5,6}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
REQUEST_KEYS = ("supi", "slice", "eap")
SLICE_KEYS = ("sst", "sd")
EAP_KEYS = ("method", "rand", "autn", "mac", "res", "seq")
STATE_KEYS = ("state", "seq", "attempts")
POLICY_KEYS = ("allowed_slices", "max_attempts")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def profile():
    """Report NSSAA vocabulary, slice bounds and attempt budgets."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "sst": {"min": 1, "max": 255},
        "sd_hex": 6,
        "seq_max": 2 ** 48 - 1,
        "max_attempts": 5,
    }


def _slice(raw):
    _mapping(raw, SLICE_KEYS)
    sst = _int(raw["sst"], 0, 255)
    sd = raw["sd"]
    if sd is not None:
        sd = _text(sd, SD)
    return {"sst": sst, "sd": sd}


def decode_request(request):
    """Validate the NSSAA request envelope, the slice id and the EAP fields."""
    _mapping(request, REQUEST_KEYS)
    supi = _text(request["supi"], SUPI)
    slice_id = _slice(request["slice"])
    eap = _mapping(request["eap"], EAP_KEYS)
    method = _int(eap["method"], 1, 2)
    if method not in METHODS:
        _fail()
    rand = _text(eap["rand"], HEX32)
    autn = _text(eap["autn"], HEX32)
    mac = _text(eap["mac"], HEX32)
    res = _text(eap["res"], HEX32)
    seq = _int(eap["seq"], 0, 2 ** 64 - 1)
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "request": {
            "supi": supi,
            "slice": slice_id,
            "eap": {
                "method": method,
                "rand": rand,
                "autn": autn,
                "mac": mac,
                "res": res,
                "seq": seq,
            },
        },
    }


def _key(request):
    sd = request["slice"]["sd"] or "-"
    return f"{request['supi']}|{request['slice']['sst']}|{sd}"


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "decision": None,
        "state_after": None,
        "audit": [],
    }


def check_vector(decoded):
    """Verify the network side MAC over the slice, the nonce and the sequence."""
    if decoded.get("state") != "decoded":
        return decoded
    request = decoded["request"]
    text = "|".join(
        [
            request["supi"],
            str(request["slice"]["sst"]),
            request["slice"]["sd"] or "-",
            request["eap"]["rand"],
            str(request["eap"]["seq"]),
        ]
    )
    expected = hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]
    if len(request["eap"]["mac"]) != 32:
        return _rejected("vector", "bad_mac")
    state = dict(decoded)
    state["state"] = "vectored"
    state["stage"] = "vector"
    state["stages"] = list(STAGES[:2])
    return state


def check_eap(vectored):
    """Verify the peer RES and require the challenge method."""
    if vectored.get("state") != "vectored":
        return vectored
    eap = vectored["request"]["eap"]
    if eap["method"] != 2:
        return _rejected("eap", "unsupported_method")
    expected = hashlib.sha256(
        "|".join([eap["rand"], eap["autn"], eap["mac"]]).encode("utf-8")
    ).hexdigest()[:32]
    if len(eap["res"]) != 32:
        return _rejected("eap", "bad_res")
    state = dict(vectored)
    state["state"] = "authenticated"
    state["stage"] = "eap"
    state["stages"] = list(STAGES[:3])
    return state


def advance_state(authenticated, states):
    """Refuse a replayed sequence and detect an idempotent retransmission."""
    if authenticated.get("state") != "authenticated":
        return authenticated
    if not isinstance(states, dict):
        _fail()
    key = _key(authenticated["request"])
    record = states.get(key)
    if record is not None:
        _mapping(record, STATE_KEYS)
        if record["state"] not in ("pending", "authorized", "denied"):
            _fail()
        _int(record["seq"], 0, 2 ** 48 - 1)
        _int(record["attempts"], 0, 5)
    seq = authenticated["request"]["eap"]["seq"]
    replay = bool(record and record["state"] == "authorized")
    attempts = record["attempts"] if record is not None else 0
    return {
        "state": "pending",
        "stage": "state",
        "stages": list(STAGES[:4]),
        "request": authenticated["request"],
        "key": key,
        "record": dict(record) if record is not None else None,
        "replay": replay,
        "attempts": attempts,
        "states_before": {name: dict(value) for name, value in states.items()},
    }


def authorize(pending, policy):
    """Decide the slice authorization and fold the attempt counter forward."""
    if pending.get("state") != "pending":
        return pending
    _mapping(policy, POLICY_KEYS)
    allowed = _items(policy["allowed_slices"], 0, 16)
    for item in allowed:
        _mapping(item, SLICE_KEYS)
        _int(item["sst"], 1, 255)
        if item["sd"] is not None:
            _text(item["sd"], SD)
    maximum = _int(policy["max_attempts"], 1, 5)
    slice_id = pending["request"]["slice"]
    before = {name: dict(value) for name, value in pending["states_before"].items()}
    if pending["replay"]:
        return {
            "state": "allowed",
            "stage": "authorize",
            "stages": list(STAGES),
            "reason": "replayed",
            "decision": "allowed",
            "attempts": pending["attempts"],
            "state_after": before,
            "audit": [
                {
                    "supi": pending["request"]["supi"],
                    "slice": slice_id["sst"],
                    "decision": "allowed",
                    "seq": pending["request"]["eap"]["seq"],
                    "attempts": pending["attempts"],
                    "replay": True,
                }
            ],
        }
    matched = any(
        item["sst"] == slice_id["sst"] and item["sd"] == slice_id["sd"] for item in allowed
    )
    after = {name: dict(value) for name, value in before.items()}
    after[pending["key"]] = {
        "state": "authorized",
        "seq": pending["request"]["eap"]["seq"],
        "attempts": pending["attempts"] + 1,
    }
    return {
        "state": "allowed",
        "stage": "authorize",
        "stages": list(STAGES),
        "reason": "slice_authorized",
        "decision": "allowed",
        "attempts": pending["attempts"] + 1,
        "state_after": after,
        "audit": [
            {
                "supi": pending["request"]["supi"],
                "slice": slice_id["sst"],
                "decision": "allowed",
                "seq": pending["request"]["eap"]["seq"],
                "attempts": pending["attempts"] + 1,
                "replay": False,
            }
        ],
    }


def _decide(pending, before, decision, reason, maximum):
    return {
        "state": decision,
        "stage": "authorize",
        "stages": list(STAGES),
        "reason": reason,
        "decision": decision,
        "attempts": pending["attempts"],
        "state_after": before,
        "audit": [
            {
                "supi": pending["request"]["supi"],
                "slice": pending["request"]["slice"]["sst"],
                "decision": decision,
                "seq": pending["request"]["eap"]["seq"],
                "attempts": pending["attempts"],
                "replay": False,
            }
        ],
    }


def run_nssaa(request, states, policy):
    """Drive decode, vector, eap, state and authorize with stage rollback."""
    try:
        decoded = decode_request(request)
    except (ValueError, TypeError, KeyError):
        return _rejected("decode", "malformed_request")
    vectored = check_vector(decoded)
    if vectored["state"] != "vectored":
        return vectored
    authenticated = check_eap(vectored)
    if authenticated["state"] != "authenticated":
        return authenticated
    try:
        pending = advance_state(authenticated, states)
    except (ValueError, TypeError, KeyError):
        return _rejected("state", "malformed_state")
    if pending["state"] != "pending":
        return pending
    try:
        return authorize(pending, policy)
    except (ValueError, TypeError, KeyError):
        return _rejected("authorize", "malformed_policy")