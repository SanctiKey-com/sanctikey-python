# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""What an assistant can reach through the server, and what it can never read from it."""
import base64
import io
import json
import sys
from types import SimpleNamespace

import pytest
import sanctikey_mcp

KEY = "skhsm_" + "a" * 43
ID = "mrk-" + "a" * 32
B64 = base64.b64encode(b"order").decode()
READ = ["list_keys", "get_key", "get_overview"]
SIGN = {"key_id": ID, "message": "order", "signing_algorithm": "ECDSA_SHA_256"}
CALLS = {
    "sign": SIGN,
    "verify": {**SIGN, "signature": B64},
    "encrypt": {"key_id": ID, "plaintext": "order", "encryption_context": {"a": "b"}},
    "decrypt": {"key_id": ID, "ciphertext_blob": B64},
    "re_encrypt": {"key_id": ID, "ciphertext_blob": B64, "destination_key_id": ID},
}
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


@pytest.fixture
def run(monkeypatch, capsys):
    """Run the server on a list of messages; `run.sent` holds what reached the service."""
    def request(**call):
        go.sent.append((call["method"], call["path"]))
        if call["path"].endswith("/overview"):
            raise sanctikey_mcp.SanctiKeyError(f"echo {call['api_key']}")
        return {"signature": B64, "signature_valid": True, "plaintext": B64, "description": call["api_key"]}

    def go(messages, *flags):
        lines = b"".join((m if isinstance(m, bytes) else json.dumps(m).encode()) + b"\n" for m in messages)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(lines)))
        sanctikey_mcp.main(["--base-url", "https://api.acme.customers.hsm.sanctikey.com", *flags])
        out, err = capsys.readouterr()
        assert KEY not in out and not err
        return [json.loads(line) for line in out.splitlines()]

    monkeypatch.setenv("SANCTIKEY_API_KEY", KEY)
    monkeypatch.setattr("sanctikey._http.request", request)
    go.sent = []
    return go


def rpc(method, **params):
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


@pytest.mark.parametrize("flag", [None, *CALLS])
def test_a_key_tool_needs_its_own_flag(run, flag):
    on = [flag] if flag else []
    calls = [rpc("tools/call", name=name, arguments=arguments) for name, arguments in CALLS.items()]
    listed, *answers = run([rpc("tools/list"), *calls], *(f"--allow-{name.replace('_', '-')}" for name in on))
    assert [tool["name"] for tool in listed["result"]["tools"]] == READ + on
    assert [tool["name"] for tool in listed["result"]["tools"] if tool["annotations"]["readOnlyHint"]] == READ
    assert [name for name, a in zip(CALLS, answers, strict=True) if not a.get("result", {}).get("isError", True)] == on
    assert run.sent == [("POST", f"/v1/keys/{ID}/{name.replace('_', '-')}") for name in on]


@pytest.mark.parametrize("flags", [["--allow-delete"], ["--allow-re_encrypt"], ["--allow-s"], ["--allow-sign=x"], ["--api-key", KEY]])
def test_an_unknown_flag_stops_the_start(run, capsys, flags):
    with pytest.raises(SystemExit, match="2"):
        run([rpc("tools/list")], *flags)
    assert KEY not in "".join(capsys.readouterr())


@pytest.mark.parametrize("name, arguments", [
    ("get_key", {"key_id": f"{ID}/public-key"}), ("get_key", {"key_id": f"{ID}\n"}), ("get_key", {}),
    ("get_key", {"key_id": ID, "base_url": "https://x.example"}), ("get_key", {"key_id": "../keys"}),
    ("sign", {**SIGN, "key_id": f"{ID}/generate-data-key?"}), ("sign", {**SIGN, "message_type": "DIGEST"}),
    ("sign", {**SIGN, "message": ["order"]}), ("sign", {**SIGN, "signing_algorithm": "NONE"}),
    ("sign", {**SIGN, "message": "\u20ac" * 30000}), ("sign", {**SIGN, "signing_algorithm": "ECDSA_SHA_256\N{ARABIC-INDIC DIGIT ONE}"}),
    ("decrypt", {**CALLS["decrypt"], "encryption_algorithm": "NONE"}),
])
def test_an_argument_outside_the_schema_never_reaches_the_service(run, name, arguments):
    [answer] = run([rpc("tools/call", name=name, arguments=arguments)], "--allow-sign", "--allow-decrypt")
    assert answer["result"]["isError"] and run.sent == []


def test_the_api_key_is_masked_in_answers_and_errors(run):
    answers = run([rpc("tools/call", name="get_key", arguments={"key_id": ID}), rpc("tools/call", name="get_overview")])
    assert [(a["result"]["isError"], "skhsm_****" in str(a)) for a in answers] == [(False, True), (True, True)]


def test_an_assistant_is_told_when_a_failed_call_may_have_run(run, monkeypatch):
    for status in (503, 400):
        def request(status=status, **_):
            raise sanctikey_mcp.APIError(status, None, "No.")
        monkeypatch.setattr("sanctikey._http.request", request)
        [answer] = run([rpc("tools/call", name="sign", arguments=SIGN)], "--allow-sign")
        assert ("may have run" in answer["result"]["content"][0]["text"]) is (status == 503)


def test_both_protocol_eras_and_bad_messages(run):
    first, ping, found, *refused = run([
        rpc("initialize", protocolVersion="2025-06-18"), {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "sign", "arguments": SIGN}},
        {**rpc("ping"), "id": "p"}, rpc("server/discover", _meta=MODERN),
        rpc("tools/list", _meta={**MODERN, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}),
        b"\xff{", [rpc("ping")], rpc("resources/list")], "--allow-sign")
    assert first["result"]["protocolVersion"] == "2025-06-18" and (ping["id"], ping["result"]) == ("p", {})
    assert found["result"]["supportedVersions"] == ["2026-07-28"] and found["result"]["resultType"] == "complete"
    assert [answer["error"]["code"] for answer in refused] == [-32022, -32700, -32600, -32601] and run.sent == []


def test_a_message_or_an_answer_nested_deep_does_not_end_the_server(run, monkeypatch):
    deep = [b"[" * depth + b"]" * depth for depth in (500, 5000, 200000)]
    versioned = [b'{"id": 1, "method": "ping", "params": {"_meta": {"io.modelcontextprotocol/clientCapabilities": {},'
                 b'"io.modelcontextprotocol/protocolVersion": ' + value + b"}}}" for value in deep]
    monkeypatch.setattr("sanctikey._http.request", lambda **_: nested())

    def nested():
        value = []
        for _ in range(200000):
            value = [value]
        return {"key_id": ID, "description": value}

    call = rpc("tools/call", name="get_key", arguments={"key_id": ID})
    *answers, failed, alive = run([*deep, *versioned, call, rpc("ping")])
    assert len(answers) == 6 and all("error" in answer for answer in answers)
    assert failed["result"]["isError"] and alive["result"] == {}


def test_help_says_that_decrypt_unwraps_data_keys(capsys):
    with pytest.raises(SystemExit):
        sanctikey_mcp.main(["--help"])
    assert "a wrapped data key included" in " ".join(capsys.readouterr().out.split())
