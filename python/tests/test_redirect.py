# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Where the API key may be sent: to the address you gave, or one label below it."""
from __future__ import annotations

import time

import pytest

from sanctikey import APIError, Client, ConfigError, _http

HOST = "api.acme.customers.hsm.sanctikey.com"
WEST, EAST = f"us-west-2.{HOST}", f"us-east-2.{HOST}"
HTTPS, KEY = "https://", "skhsm_" + "a" * 43
PATH = "/v1/keys/mrk-1/encrypt"
ELSEWHERE = {"Location": "https://elsewhere.example/v1/keys"}
DONE = (200, {}, b'{"ciphertext_blob": "eA=="}')


def _client(**kwargs):
    return Client(base_url=f"https://{HOST}", api_key=KEY, **kwargs)


def _to(host):
    return 307, {"Location": HTTPS + host + PATH}, b""


def _west(sent):
    return _to(WEST) if sent.host == HOST else DONE


def _hosts(server):
    """The hosts asked since the last look; each request carried the key."""
    asked = [sent.host for sent in server.requests]
    assert all(sent.headers["Authorization"] == f"Bearer {KEY}" for sent in server.requests)
    server.requests.clear()
    return asked


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "call",
    [lambda c: c.keys.get("mrk-1"), lambda c: c.keys.create(key_spec="RSA_2048", key_usage="SIGN_VERIFY"),
     lambda c: c.crypto.encrypt("mrk-1", b"x")],
    ids=["GET", "POST", "key operation"],
)
def test_a_redirect_is_refused_and_named(server, call, status):
    server.answer = lambda _: (status, ELSEWHERE, b"")
    with pytest.raises(APIError, match="elsewhere.example"):
        call(_client())
    assert _hosts(server) == [HOST]


@pytest.mark.parametrize("address, target", [(HOST, HOST), (HOST, WEST), (f"{HOST.upper()}/", WEST)])
def test_the_own_host_and_one_label_below_are_followed(server, address, target):
    answers = [_to(target), DONE]
    server.answer = lambda _: answers.pop(0)
    client = Client(base_url=f"https://{address}", api_key=KEY)
    assert client.crypto.encrypt("mrk-1", b"x") == {"ciphertext_blob": "eA=="}
    first, second = server.requests
    assert (second.method, second.path, second.body) == (first.method, first.path, first.body)
    assert _hosts(server) == [HOST, target]


TAILS = [  # what follows https:// in a refused address
    f"a.{WEST}{PATH}", f"elsewhere.example{PATH}", f"evil{HOST}{PATH}", f"{WEST}.elsewhere.example{PATH}",
    HOST.replace(".", "-", 1) + PATH, HOST.removeprefix("api.") + PATH, f"{WEST}:8443{PATH}", f"{WEST}:443{PATH}",
    f"user@{WEST}{PATH}", f"{WEST}@elsewhere.example{PATH}", f"{WEST.upper()}{PATH}", f"{WEST}.{PATH}",
    f"us%2Dwest-2.{HOST}{PATH}", f"elsewhere.example%2F.{HOST}{PATH}", f".{HOST}{PATH}",
    f"elsewhere.example\\.{HOST}{PATH}", f"elsewhere.example#.{HOST}{PATH}", f"elsewhere.example?.{HOST}{PATH}",
    f"[::1]{PATH}", f"[::1].{HOST}{PATH}", f"\u00fcs.{HOST}{PATH}",
    f"{WEST}{PATH}#x", f"{WEST}{PATH}?x=1", f"{WEST}{PATH}\r\n x", f"{WEST}/v1/keys/mrk-2/encrypt",
]


@pytest.mark.parametrize("status, location", [
    (307, None), (307, ""), (307, PATH), (307, f"//{WEST}{PATH}"), (307, "http://" + WEST + PATH),
    (307, HTTPS.upper() + WEST + PATH), (302, HTTPS + WEST + PATH), *((307, HTTPS + tail) for tail in TAILS),
])
def test_any_other_address_is_refused_and_gets_no_request(server, status, location):
    server.answer = lambda _: (status, {} if location is None else {"Location": location}, b"")
    with pytest.raises(APIError):
        _client().crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST]


@pytest.mark.parametrize("operation, call", [
    ("encrypt", lambda c: c.encrypt("mrk-1", b"x")), ("decrypt", lambda c: c.decrypt("mrk-1", "eA==")),
    ("sign", lambda c: c.sign("mrk-1", b"x", signing_algorithm="A")),
    ("verify", lambda c: c.verify("mrk-1", b"x", "eA==", signing_algorithm="A")),
    ("re-encrypt", lambda c: c.re_encrypt("mrk-1", "eA==", destination_key_id="mrk-2")),
    ("generate-data-key", lambda c: c.generate_data_key("mrk-1")),
])
def test_every_operation_with_a_key_follows(server, operation, call):
    server.answer = lambda sent: (307, {"Location": HTTPS + WEST + sent.path}, b"") if sent.host == HOST else (
        200, {}, b'{"plaintext": "eA==", "signature_valid": true, "signature": "eA==", "ciphertext_blob": "eA=="}')
    call(_client().crypto)
    assert [sent.path for sent in server.requests] == [f"/v1/keys/mrk-1/{operation}"] * 2
    assert _hosts(server) == [HOST, WEST]


def test_only_an_operation_with_a_key_follows(server):
    server.answer = lambda sent: (307, {"Location": HTTPS + WEST + sent.path}, b"")
    for call in (lambda c: c.keys.get("mrk-1"),
                 lambda c: c.keys.cancel_deletion("mrk-1")):
        with pytest.raises(APIError, match="refused"):
            call(_client(preferred_region="us-west-2"))
        assert _hosts(server) == [HOST]


@pytest.mark.parametrize("region", ["us-west-2", "us-west-2-direct", "US-West-2"])
def test_a_regions_host_is_not_an_address(region):
    with pytest.raises(ConfigError, match=f"https://{HOST}"):
        Client(base_url=HTTPS + f"{region}.{HOST}/", api_key=KEY)


def test_the_host_of_a_key_is_kept_for_five_minutes(server, monkeypatch):
    now = 1000.0
    monkeypatch.setattr(time, "monotonic", lambda: now)
    server.answer = _west
    client = _client()
    client.crypto.encrypt("mrk-1", b"x")
    now += 299
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST, WEST, WEST]
    server.answer = lambda _: DONE
    client.crypto.encrypt("mrk-2", b"x")
    now += 2
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST, HOST]


def test_a_kept_host_that_does_not_answer_is_forgotten(server):
    server.answer = _west
    client = _client()
    client.crypto.encrypt("mrk-1", b"x")
    _hosts(server)
    server.answer = lambda _: (200, {}, b"cut o")  # It may have run, so it is not sent again.
    with pytest.raises(APIError, match="bad_answer"):
        client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [WEST]
    server.answer = _west
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST, WEST]

    server.dead, server.answer = {WEST}, lambda _: DONE
    client.crypto.encrypt("mrk-1", b"x")
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST, HOST]


@pytest.mark.parametrize("status, then", [(500, HOST), (503, HOST), (400, WEST)])
def test_after_a_region_failed_the_next_call_goes_home(server, status, then):
    server.answer = lambda sent: (status, {}, b"{}") if sent.host == WEST else DONE
    client = _client(preferred_region="us-west-2")
    with pytest.raises(APIError):  # It may have run, so it is not sent again.
        client.crypto.encrypt("mrk-1", b"x")
    server.answer = lambda _: DONE
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [WEST, then]


def test_a_fourth_redirect_stops(server):
    server.answer = lambda sent: _to(WEST if sent.host != WEST else EAST)
    with pytest.raises(APIError, match="too_many_redirects"):
        _client().crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [HOST, WEST, EAST, WEST]


def test_a_preferred_region_changes_only_the_first_call(server):
    server.answer = lambda _: DONE
    client = _client(preferred_region="us-west-2")
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [WEST]
    server.answer = lambda sent: _to(HOST) if sent.host == WEST else DONE
    client.crypto.encrypt("mrk-1", b"x")
    client.crypto.encrypt("mrk-1", b"x")
    assert _hosts(server) == [WEST, HOST, HOST]
    server.dead = {WEST}
    client.crypto.encrypt("mrk-2", b"x")
    assert _hosts(server) == [HOST]
    for wrong in ("", "elsewhere.example/", "us-west-2.elsewhere", "us-west-2\n"):
        with pytest.raises(ConfigError, match="preferred_region"):
            _client(preferred_region=wrong)


def test_a_connection_that_never_opened_is_told_apart():
    with pytest.raises(_http.NotConnected):
        _http._Connection("localhost", 1, timeout=1).connect()
