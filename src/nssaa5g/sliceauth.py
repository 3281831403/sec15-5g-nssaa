"""5G NSSAA: slice id checks, EAP vector, MAC/RES checks, state and authorization."""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid nssaa request"
STAGES = ("decode", "vector", "eap", "state", "authorize")
METHOD_IDENTITY = 1
METHOD_CHALLENGE = 2
METHODS = (METHOD_IDENTITY, METHOD_CHALLENGE)
SUPI = re.compile(r"^imsi-[0-9]{15}$")
SD = re.compile(r"^[0-9a-f]{6}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
REQUEST_KEYS = ("supi", "slice", "eap")
SLICE_KEYS = ("sst", "sd")
EAP_KEYS = ("method", "rand", "autn", "mac", "res", "seq")
STATE_KEYS = ("state", "seq", "attempts")
POLICY_KEYS = ("allowed_slices", "max_attempts")

SEQ_MAX = 2 ** 48 - 1
ATTEMPTS_MAX = 5
STATE_PENDING = "pending"
STATE_AUTHORIZED = "authorized"
STATE_DENIED = "denied"
STATE_VALUES = (STATE_PENDING, STATE_AUTHORIZED, STATE_DENIED)

REASON_BAD_MAC = "bad_mac"
REASON_BAD_RES = "bad_res"
REASON_UNSUPPORTED_METHOD = "unsupported_method"
REASON_REPLAYED = "replayed"
REASON_SLICE_NOT_ALLOWED = "slice_not_allowed"
REASON_ATTEMPTS_EXHAUSTED = "attempts_exhausted"
REASON_SLICE_AUTHORIZED = "slice_authorized"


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


def _empty_sd(value):
    """The discriminator is six lowercase hex digits or empty (None / '')."""
    return value is None or value == ""


def _sd_placeholder(sd):
    """Default discriminator is represented by a hyphen in bound strings/keys."""
    return sd or "-"


def profile():
    """Report NSSAA vocabulary, slice bounds and attempt budgets."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "sst": {"min": 1, "max": 255},
        "sd_hex": 6,
        "seq_max": SEQ_MAX,
        "max_attempts": ATTEMPTS_MAX,
    }


def _slice(raw):
    _mapping(raw, SLICE_KEYS)
    sst = _int(raw["sst"], 1, 255)
    sd = raw["sd"]
    if _empty_sd(sd):
        sd = None
    else:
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
    seq = _int(eap["seq"], 0, SEQ_MAX)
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
    sd = _sd_placeholder(request["slice"]["sd"])
    return f"{request['supi']}|{request['slice']['sst']}|{sd}"


def _mac_text(request):
    return "|".join(
        [
            request["supi"],
            str(request["slice"]["sst"]),
            _sd_placeholder(request["slice"]["sd"]),
            request["eap"]["rand"],
            str(request["eap"]["seq"]),
        ]
    )


def _mac_value(request):
    return hashlib.sha256(_mac_text(request).encode("utf-8")).hexdigest()[:32]


def _res_text(eap):
    return "|".join([eap["rand"], eap["autn"], eap["mac"]])


def _res_value(eap):
    return hashlib.sha256(_res_text(eap).encode("utf-8")).hexdigest()[:32]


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
    expected = _mac_value(request)
    if not hmac.compare_digest(expected, request["eap"]["mac"]):
        return _rejected("vector", REASON_BAD_MAC)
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
    if eap["method"] != METHOD_CHALLENGE:
        return _rejected("eap", REASON_UNSUPPORTED_METHOD)
    expected = _res_value(eap)
    if not hmac.compare_digest(expected, eap["res"]):
        return _rejected("eap", REASON_BAD_RES)
    state = dict(vectored)
    state["state"] = "authenticated"
    state["stage"] = "eap"
    state["stages"] = list(STAGES[:3])
    return state


def _copy_states(states):
    return {name: dict(value) for name, value in states.items()}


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
        if record["state"] not in STATE_VALUES:
            _fail()
        _int(record["seq"], 0, SEQ_MAX)
        _int(record["attempts"], 0, ATTEMPTS_MAX)
    seq = authenticated["request"]["eap"]["seq"]
    if record is not None and seq < record["seq"]:
        # A sequence behind the recorded high water mark is a replay: stop at
        # the state segment with no decision, state fold or audit.
        return _rejected("state", REASON_REPLAYED)
    # Equal sequence plus an already authorized record is an idempotent
    # retransmission of the first result; the attempt counter must not move.
    retransmit = bool(
        record is not None
        and seq == record["seq"]
        and record["state"] == STATE_AUTHORIZED
    )
    attempts = record["attempts"] if record is not None else 0
    return {
        "state": STATE_PENDING,
        "stage": "state",
        "stages": list(STAGES[:4]),
        "request": authenticated["request"],
        "key": key,
        "record": dict(record) if record is not None else None,
        "replay": retransmit,
        "attempts": attempts,
        "states_before": _copy_states(states),
    }


def _audit(pending, decision, attempts, replay):
    return [
        {
            "supi": pending["request"]["supi"],
            "slice": pending["request"]["slice"]["sst"],
            "decision": decision,
            "seq": pending["request"]["eap"]["seq"],
            "attempts": attempts,
            "replay": replay,
        }
    ]


def _decide(pending, before, decision, reason):
    return {
        "state": decision,
        "stage": "authorize",
        "stages": list(STAGES),
        "reason": reason,
        "decision": decision,
        "attempts": pending["attempts"],
        "state_after": before,
        "audit": _audit(pending, decision, pending["attempts"], False),
    }


def _slice_allowed(slice_id, allowed):
    for item in allowed:
        item_sd = item["sd"] or None
        request_sd = slice_id["sd"] or None
        if item["sst"] == slice_id["sst"] and item_sd == request_sd:
            return True
    return False


def authorize(pending, policy):
    """Decide the slice authorization and fold the attempt counter forward."""
    if pending.get("state") != STATE_PENDING:
        return pending
    _mapping(policy, POLICY_KEYS)
    allowed = _items(policy["allowed_slices"], 0, 16)
    for item in allowed:
        _mapping(item, SLICE_KEYS)
        _int(item["sst"], 1, 255)
        if not _empty_sd(item["sd"]):
            _text(item["sd"], SD)
    maximum = _int(policy["max_attempts"], 1, ATTEMPTS_MAX)
    slice_id = pending["request"]["slice"]
    before = _copy_states(pending["states_before"])
    if pending["replay"]:
        # Retransmission: return the original decision verbatim, keep the
        # state table and the attempt count untouched and flag the audit.
        return {
            "state": "allowed",
            "stage": "authorize",
            "stages": list(STAGES),
            "reason": REASON_REPLAYED,
            "decision": "allowed",
            "attempts": pending["attempts"],
            "state_after": before,
            "audit": _audit(pending, "allowed", pending["attempts"], True),
        }
    if not _slice_allowed(slice_id, allowed):
        return _decide(pending, before, "rejected", REASON_SLICE_NOT_ALLOWED)
    if pending["attempts"] >= maximum:
        return _decide(pending, before, "rejected", REASON_ATTEMPTS_EXHAUSTED)
    attempts = pending["attempts"] + 1
    after = _copy_states(before)
    after[pending["key"]] = {
        "state": STATE_AUTHORIZED,
        "seq": pending["request"]["eap"]["seq"],
        "attempts": attempts,
    }
    return {
        "state": "allowed",
        "stage": "authorize",
        "stages": list(STAGES),
        "reason": REASON_SLICE_AUTHORIZED,
        "decision": "allowed",
        "attempts": attempts,
        "state_after": after,
        "audit": _audit(pending, "allowed", attempts, False),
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
    if pending["state"] != STATE_PENDING:
        return pending
    try:
        return authorize(pending, policy)
    except (ValueError, TypeError, KeyError):
        return _rejected("authorize", "malformed_policy")
