"""Public acceptance tests for the 5G NSSAA exercise."""

from __future__ import annotations

import hashlib

import pytest

from nssaa5g import (
    STAGES,
    advance_state,
    authorize,
    check_eap,
    check_vector,
    decode_request,
    profile,
    run_nssaa,
)

SUPI = "imsi-123456789012345"
RAND = "a" * 32
AUTN = "b" * 32
POLICY = {"allowed_slices": [{"sst": 1, "sd": "000001"}], "max_attempts": 3}


def mac_value(supi=SUPI, sst=1, sd="000001", rand=RAND, seq=1):
    text = "|".join([supi, str(sst), sd or "-", rand, str(seq)])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def res_value(rand=RAND, autn=AUTN, mac=None):
    text = "|".join([rand, autn, mac_value() if mac is None else mac])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def request(seq=1, sst=1, sd="000001", supi=SUPI, mac=None, res=None, method=2, rand=RAND, autn=AUTN):
    tag = mac_value(supi, sst, sd, rand, seq) if mac is None else mac
    return {
        "supi": supi,
        "slice": {"sst": sst, "sd": sd},
        "eap": {
            "method": method,
            "rand": rand,
            "autn": autn,
            "mac": tag,
            "res": res_value(rand, autn, tag) if res is None else res,
            "seq": seq,
        },
    }


def test_vocabulary_and_slice_bounds():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["methods"] == [1, 2]
    assert front["sst"] == {"min": 1, "max": 255}
    assert decode_request(request())["state"] == "decoded"

    with pytest.raises(ValueError):
        decode_request(request(sst=0))
    with pytest.raises(ValueError):
        decode_request(request(sst=256))
    assert decode_request(request(sst=255))["state"] == "decoded"

    with pytest.raises(ValueError):
        decode_request(request(seq=2 ** 48))
    with pytest.raises(ValueError):
        decode_request(request(seq=-1))
    assert decode_request(request(seq=2 ** 48 - 1))["state"] == "decoded"


def test_supi_and_slice_descriptor():
    with pytest.raises(ValueError):
        decode_request(request(supi="imsi-12345678901234"))
    with pytest.raises(ValueError):
        decode_request(request(supi="123456789012345"))
    with pytest.raises(ValueError):
        decode_request(request(sd="00001"))
    with pytest.raises(ValueError):
        decode_request(request(sd="00000A"))
    assert decode_request(request(sd=None))["state"] == "decoded"


def test_mac_binds_slice_and_sequence():
    stale = mac_value()
    out = run_nssaa(request(seq=2, mac=stale), {}, POLICY)
    assert out["state"] == "rejected" and out["stage"] == "vector"
    assert out["reason"] == "bad_mac" and out["stages"] == ["decode", "vector"]
    assert out["audit"] == [] and out["state_after"] is None

    wrong_slice = mac_value(sd="000002")
    assert run_nssaa(request(sd="000002", mac=mac_value()), {}, POLICY)["state"] == "rejected"


def test_res_must_match_challenge():
    out = run_nssaa(request(res="0" * 32), {}, POLICY)
    assert out["stage"] == "eap" and out["reason"] == "bad_res"
    assert out["stages"] == ["decode", "vector", "eap"]
    assert check_eap(check_vector(decode_request(request())))["state"] == "authenticated"


def test_authorization_flow():
    first = run_nssaa(request(), {}, POLICY)
    assert first["state"] == "allowed" and first["stages"] == list(STAGES)
    assert first["decision"] == "allowed" and first["attempts"] == 1
    key = f"{SUPI}|1|000001"
    assert first["state_after"] == {key: {"state": "authorized", "seq": 1, "attempts": 1}}
    assert first["audit"][0]["decision"] == "allowed"

    replay = run_nssaa(request(), first["state_after"], POLICY)
    assert replay["reason"] == "replayed"
    assert replay["state_after"] == first["state_after"]
    assert replay["attempts"] == 1

    ready = advance_state(check_eap(check_vector(decode_request(request(seq=4, mac=mac_value(seq=4))))), {})
    assert ready["state"] == "pending"
    assert authorize(ready, POLICY)["state"] == "allowed"
    with pytest.raises(ValueError):
        decode_request(request(sd="00001"))