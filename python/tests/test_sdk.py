# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""SanctiKey SDK unit tests, without a network. Redirects are covered in test_redirect.py."""
from __future__ import annotations

import base64
import copy
import http.client
import json
import pickle
import socket
import ssl
import time
import urllib.parse
from unittest import mock

import pytest

from sanctikey import (
    APIError,
    AuthError,
    Client,
    ConfigError,
    NotFoundError,
    RateLimitError,
    ValidationError,
    __version__,
    _http,
)

KEY, OTHER = "skhsm_" + "a" * 43, "skhsm_" + "b" * 43
API = "api.acme.customers.hsm.sanctikey.com"
URL = f"https://{API}"
ALG = "ECDSA_SHA_256"


def _client():
    return Client(base_url=URL, api_key=KEY)


def _failed_connect(cause):
    failed = _http.NotConnected()
    failed.__cause__ = cause
    return failed


class TestConfigAndKeyHygiene:
    def test_requires_https(self):
        with pytest.raises(ConfigError):
            Client(base_url="http://insecure.example", api_key=KEY)
        with pytest.raises(ConfigError):
            _http.request(base_url="http://insecure.example", api_key=KEY, method="GET", path="/v1/keys")

    @pytest.mark.parametrize("address", [
        None, "", f"{URL}\n", f"{URL}/ x", URL.replace("api", "me@api", 1), URL.replace("api.", "api..", 1),
        URL.replace("acme", "a" * 64, 1), f"{URL}?x", f"{URL}#x"])
    def test_an_address_that_cannot_be_used_is_refused(self, address):
        with pytest.raises(ConfigError, match="base_url"):
            Client(base_url=address, api_key=KEY)

    @pytest.mark.parametrize("timeout", [None, 0, -1, 3601, float("nan"), "30"])
    def test_a_timeout_that_cannot_be_used_is_refused(self, timeout):
        with pytest.raises(ConfigError, match="timeout"):
            Client(base_url=URL, api_key=KEY, timeout=timeout)

    @pytest.mark.parametrize("given, used", [(None, KEY), (OTHER, OTHER), ("", None)])
    def test_only_a_missing_key_comes_from_the_environment(self, server, monkeypatch, given, used):
        monkeypatch.setenv("SANCTIKEY_API_KEY", KEY)
        server.answer = lambda _: (200, {}, b"{}")
        if used is None:
            with pytest.raises(ConfigError, match="SANCTIKEY_API_KEY"):
                Client(base_url=URL, api_key=given)
        else:
            Client(base_url=URL, api_key=given).account.get()
            assert server.requests[0].headers["Authorization"] == f"Bearer {used}"

    def test_no_key_fails_clearly(self, monkeypatch):
        monkeypatch.delenv("SANCTIKEY_API_KEY", raising=False)
        with pytest.raises(ConfigError, match="SANCTIKEY_API_KEY"):
            Client(base_url=URL)

    @pytest.mark.parametrize("tail", ["\n", "\r\n", " x", "\u00e9", ""])
    def test_a_malformed_key_is_refused_and_not_shown(self, tail):
        key = "skhsm_" + "a" * 43 * bool(tail) + tail
        with pytest.raises(ConfigError) as caught:
            Client(base_url=URL, api_key=key)
        assert "aaa" not in str(caught.value)

    def test_repr_shows_nothing_of_the_key(self):
        assert repr(_client()) == f"Client(base_url='{URL}', api_key='skhsm_****')"
        assert not hasattr(_client(), "api_key")

    @pytest.mark.parametrize("take", [pickle.dumps, copy.copy, copy.deepcopy])
    def test_a_client_is_not_pickled_or_copied(self, take):
        with pytest.raises(TypeError, match="API key"):
            take(_client())


def test_a_mock_of_the_client_has_the_groups_and_their_signatures():
    for fake in (mock.create_autospec(Client, instance=True), mock.create_autospec(Client)(URL)):
        fake.crypto.sign("mrk-1", b"x", signing_algorithm=ALG)
        fake.keys.list(), fake.account.get()
        with pytest.raises(TypeError):
            fake.crypto.sign("mrk-1", b"x", algorithm=ALG)
        with pytest.raises(AttributeError):
            fake.crypto.sgin


class TestTransport:
    def test_the_context_is_its_own_and_checks_certificates(self, monkeypatch):
        seen = []
        monkeypatch.setattr(ssl, "_create_default_https_context", ssl._create_unverified_context)
        monkeypatch.setattr(_http._Https, "do_open", lambda self, kind, req, context=None: seen.append(context))
        _http._Https().https_open(None)
        assert seen[0].verify_mode == ssl.CERT_REQUIRED and seen[0].check_hostname
        assert seen[0].minimum_version >= ssl.TLSVersion.TLSv1_2

    @pytest.mark.parametrize("host, used", [("MINIMUM_SUPPORTED", "TLSv1_2"), ("TLSv1_3", "TLSv1_3")])
    def test_a_stricter_tls_policy_of_the_host_is_kept(self, monkeypatch, host, used):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion[host]
        monkeypatch.setattr(ssl, "create_default_context", lambda: context)
        monkeypatch.setattr(_http._Https, "do_open", lambda *_, **__: None)
        _http._Https().https_open(None)
        assert context.minimum_version == ssl.TLSVersion[used]

    def test_the_opener_opens_https_only(self):
        assert set(_http._OPENER.handle_open) <= {"https"}

    def test_the_user_agent_names_the_sdk_and_nothing_else(self, server):
        server.answer = lambda _: (200, {}, b"{}")
        _client().account.get()
        sent = {name.lower(): value for name, value in server.requests[0].headers.items()}
        assert sent["user-agent"] == f"sanctikey-python/{__version__}"

    def test_a_read_is_repeated_with_jitter_and_waits_as_asked(self, server, monkeypatch):
        waits = []
        monkeypatch.setattr(time, "sleep", waits.append)
        server.answer = lambda _: (429, {}, b"{}")
        with pytest.raises(RateLimitError):
            _client().keys.list()
        assert [base / 2 <= wait <= base for wait, base in zip(waits, (0.5, 1, 2), strict=True)] == [True] * 3
        assert waits != [0.5, 1, 2]
        waits.clear()
        server.answer = lambda _: (429, {"Retry-After": "7"}, b"{}") if not waits else (200, {}, b'{"keys": []}')
        _client().keys.list()
        assert waits == [7]
        server.answer = lambda _: (429, {"Retry-After": "3600"}, b"{}")
        with pytest.raises(RateLimitError):
            _client().keys.list()
        assert waits == [7]


class TestCrypto:
    def test_data_is_bytes_and_binary_answers_are_text(self, server):
        text = base64.b64encode(b"\x00\xff").decode()
        answer = {"ciphertext_blob": text, "plaintext": text, "signature": text, "signature_valid": True}
        server.answer = lambda _: (200, {}, json.dumps(answer).encode())
        crypto = _client().crypto
        assert crypto.decrypt("mrk-1", crypto.encrypt("mrk-1", b"\x00\xff")["ciphertext_blob"]) == b"\x00\xff"
        signature = crypto.sign("mrk-1", b"m", signing_algorithm=ALG)["signature"]
        assert crypto.verify("mrk-1", b"m", signature, signing_algorithm=ALG) is True
        bodies = [json.loads(sent.body) for sent in server.requests]
        assert bodies[0]["plaintext"] == bodies[1]["ciphertext_blob"] == bodies[3]["signature"] == text

    @pytest.mark.parametrize("call", [
        lambda c: c.verify("mrk-1", b"m", b"sig", signing_algorithm=ALG), lambda c: c.decrypt("mrk-1", b"x"),
        lambda c: c.re_encrypt("mrk-1", b"x", destination_key_id="mrk-2")])
    def test_bytes_where_the_api_gave_text_are_refused(self, server, call):
        with pytest.raises(ValidationError, match="base64 text"):
            call(_client().crypto)
        assert server.requests == []

    @pytest.mark.parametrize("size, call", [
        (65536, lambda c, data: c.sign("mrk-1", data, signing_algorithm=ALG)),
        (65536, lambda c, data: c.verify("mrk-1", data, "eA==", signing_algorithm=ALG)),
        (4096, lambda c, data: c.encrypt("mrk-1", data))], ids=["sign", "verify", "encrypt"])
    def test_data_of_a_size_the_api_refuses_is_not_sent(self, server, size, call):
        server.answer = lambda _: (200, {}, b'{"signature": "eA==", "signature_valid": true, "ciphertext_blob": "eA=="}')
        call(_client().crypto, b"a" * size)
        for data in (b"", b"a" * (size + 1)):
            with pytest.raises(ValidationError, match=f"{size:,}"):
                call(_client().crypto, data)
        assert len(server.requests) == 1

    def test_encryption_algorithm_is_sent_when_given(self):
        c, sha = _client(), "RSAES_OAEP_SHA_256"
        with mock.patch.object(c, "_call", return_value={"plaintext": ""}) as m:
            c.crypto.encrypt("mrk-1", b"x", encryption_algorithm=sha)
            c.crypto.decrypt("mrk-1", "eA==", encryption_algorithm=sha)
            c.crypto.re_encrypt("mrk-1", "eA==", destination_key_id="mrk-2",
                                source_encryption_algorithm=sha, destination_encryption_algorithm=sha)
            sent = [{k: v for k, v in call.kwargs["body"].items() if "algorithm" in k} for call in m.call_args_list]
        assert sent == [{"encryption_algorithm": sha}] * 2 + [
            {"source_encryption_algorithm": sha, "destination_encryption_algorithm": sha}]


class TestErrorMapping:
    @pytest.mark.parametrize("status, kind", [
        (400, APIError), (401, AuthError), (403, AuthError), (404, NotFoundError), (408, APIError), (409, APIError),
        (503, APIError)])
    def test_an_answer_becomes_an_error(self, server, status, kind):
        body = {"statusCode": status, "message": "No.", "fields": [{"field": "key_spec", "message": "Must be X."}, 1]}
        server.answer = lambda _: (status, {"Retry-After": "7"}, json.dumps(body).encode())
        with pytest.raises(APIError) as caught:
            _client().keys.delete("mrk-1")
        error = copy.copy(caught.value)  # as pickle builds it again
        assert type(error) is kind and (error.status, error.code, error.message) == (status, None, "No.")
        assert (error.fields, error.retry_after) == ({"key_spec": "Must be X."}, 7)
        assert str(error) == f"[{status}] No. key_spec: Must be X."
        assert error.may_have_run is (status in (408, 503)) and len(server.requests) == 1

    @pytest.mark.parametrize("fault, code, may_have_run", [
        (_failed_connect(socket.gaierror()), "name_not_found", False),
        (_failed_connect(ssl.SSLCertVerificationError()), "certificate", False),
        (_failed_connect(TimeoutError()), "timeout", False),
        (_failed_connect(ConnectionRefusedError()), "connection_failed", False),
        (TimeoutError(), "timeout", True),
        (http.client.RemoteDisconnected(), "connection_failed", True),
        (ssl.SSLError(1, "cut"), "connection_failed", True),
        *((body, "bad_answer", True) for body in (
            b"", b"<html>", b"\xff", b"[1]", b"null", b"{}", b'{"signature": ""}', b'{"signature": 1}', b'{"signature": ', b"[" * 200000,
            b'{"signature": "' + b"a" * 4 * 1024 * 1024 + b'"}')),
    ], ids=range(18))
    def test_every_failure_is_an_api_error(self, server, fault, code, may_have_run):
        def answer(_):
            if isinstance(fault, Exception):
                raise fault
            return 200, {}, fault

        server.answer = answer
        with pytest.raises(APIError) as caught:
            _client().crypto.sign("mrk-1", b"x", signing_algorithm=ALG)
        error = caught.value
        assert (error.status, error.code, error.may_have_run) == (0, code, may_have_run)
        assert error.__context__ is None and len(server.requests) == 1

    @pytest.mark.parametrize("valid", ["true", "false", 1, 0, None, [True], {}])
    def test_verify_takes_a_boolean_and_nothing_else(self, server, valid):
        for answer in (True, False):
            server.answer = lambda _, a=answer: (200, {}, json.dumps({"signature_valid": a}).encode())
            assert _client().crypto.verify("mrk-1", b"m", "eA==", signing_algorithm=ALG) is answer
        server.answer = lambda _: (200, {}, json.dumps({"signature_valid": valid}).encode())
        with pytest.raises(APIError, match="bad_answer"):
            _client().crypto.verify("mrk-1", b"m", "eA==", signing_algorithm=ALG)

    @pytest.mark.parametrize("text", ["e", "eA==!", "e A=="])
    def test_a_plaintext_that_is_not_base64_is_an_api_error(self, server, text):
        server.answer = lambda _: (200, {}, json.dumps({"plaintext": text}).encode())
        with pytest.raises(APIError, match="bad_answer"):
            _client().crypto.decrypt("mrk-1", "eA==")

    @pytest.mark.parametrize("status, headers, body", [
        (400, {}, {"code": KEY, "message": f"Bearer {KEY}", "fields": [{"field": KEY, "message": KEY}]}),
        (307, {"Location": f"https://elsewhere.example/{KEY}"}, {}), (307, {"Location": f"https://{KEY}/"}, {})])
    def test_the_key_is_masked_in_what_the_server_sends(self, server, status, headers, body):
        server.answer = lambda _: (status, headers, json.dumps(body).encode())
        with pytest.raises(APIError) as caught:
            _client().keys.get("mrk-1")
        assert "aaaa" not in f"{caught.value!r} {caught.value} {vars(caught.value)}"


CRAFTED = ["mrk-1/regions/us-west-2", "../requests?x=1", "mrk-1#", "%2e%2e"]
PATHS = [  # the call, and the method and path it sends with the escaped id in place of {}
    (lambda c, i: c.keys.get(i), "GET /v1/keys/{}"),
    (lambda c, i: c.keys.public_key(i), "GET /v1/keys/{}/public-key"),
    (lambda c, i: c.keys.delete(i), "DELETE /v1/keys/{}"),
    (lambda c, i: c.keys.cancel_deletion(i), "POST /v1/keys/{}/cancel-deletion"),
    (lambda c, i: c.keys.assign_partition(i, partition_id="../x"), "PUT /v1/keys/{}/partition"),
    (lambda c, i: c.crypto.encrypt(i, b"x"), "POST /v1/keys/{}/encrypt"),
    (lambda c, i: c.crypto.decrypt(i, "eA=="), "POST /v1/keys/{}/decrypt"),
    (lambda c, i: c.crypto.sign(i, b"x", signing_algorithm="A"), "POST /v1/keys/{}/sign"),
    (lambda c, i: c.crypto.verify(i, b"x", "eA==", signing_algorithm="A"), "POST /v1/keys/{}/verify"),
    (lambda c, i: c.crypto.re_encrypt(i, "eA==", destination_key_id="../x"), "POST /v1/keys/{}/re-encrypt"),
    (lambda c, i: c.crypto.generate_data_key(i), "POST /v1/keys/{}/generate-data-key"),
]


@pytest.mark.parametrize("call, path", PATHS, ids=[path for _, path in PATHS])
def test_a_crafted_id_cannot_reach_another_route(server, call, path):
    answer = {"key_id": "mrk-1", "public_key_pem": "x", "plaintext": "eA==", "ciphertext_blob": "eA==", "signature": "eA==",
              "signature_valid": True}
    server.answer = lambda _: (200, {}, json.dumps(answer).encode())
    for crafted in CRAFTED:
        server.requests.clear()
        call(_client(), crafted)
        [sent] = server.requests
        assert f"{sent.method} {sent.path}" == path.format(urllib.parse.quote(crafted, safe=""))
    for refused in ("", ".", "..", None):  # escaping leaves these as they are
        server.requests.clear()
        with pytest.raises(ValidationError):
            call(_client(), refused)
        assert server.requests == []


def test_the_calls_without_an_id(server):
    server.answer = lambda _: (200, {}, b'{"key_id": "mrk-1", "keys": []}')
    c = _client()
    c.keys.create(key_spec="RSA_2048", key_usage="SIGN_VERIFY")
    c.keys.create(key_spec="RSA_2048", key_usage="SIGN_VERIFY", idempotency_token="release-7")
    c.keys.list(next_token="a b")
    c.account.get()
    body = {"key_spec": "RSA_2048", "key_usage": "SIGN_VERIFY"}
    assert [json.loads(sent.body) for sent in server.requests[:2]] == [body, {**body, "idempotency_token": "release-7"}]
    assert [f"{sent.method} {sent.path}" for sent in server.requests] == [
        "POST /v1/keys", "POST /v1/keys", "GET /v1/keys?next_token=a+b", "GET /v1/account/overview"]
