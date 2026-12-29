# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Every Python example in the README runs against a fake server."""
from __future__ import annotations

import base64
import json
import pathlib
import re
import runpy
import sys
from types import SimpleNamespace

import pytest

README = pathlib.Path(__file__).resolve().parents[1] / "README.md"
BLOCKS = re.findall(r"(?ms)^```python\n(.*?)^```", README.read_text())
B64 = base64.b64encode(b"k" * 32).decode()
KEY_ID = "mrk-1"

# Keyed by the last part of the path.
ANSWERS = {
    "keys": {"key_id": KEY_ID, "key_arn": "arn:example", "key_spec": "ECC_NIST_P256",
             "key_usage": "SIGN_VERIFY", "description": "", "status": "ENABLED",
             "partition_id": "default", "created_at": "2026-01-01T00:00:00Z", "created_by": "u-1"},
    "sign": {"key_id": KEY_ID, "signing_algorithm": "ECDSA_SHA_256", "signature": B64},
    "verify": {"key_id": KEY_ID, "signing_algorithm": "ECDSA_SHA_256", "signature_valid": True},
    "encrypt": {"key_id": KEY_ID, "ciphertext_blob": B64, "key_version": "1"},
    "decrypt": {"key_id": KEY_ID, "plaintext": B64},
    "generate-data-key": {"key_id": KEY_ID, "plaintext": B64, "ciphertext_blob": B64, "key_spec": "AES_256"},
    "public-key": {"key_id": KEY_ID, "public_key_pem": "PEM", "algorithms": ["ECDSA_SHA_256"]},
    "overview": {"tenant_id": "t-1", "aws_region": "us-east-1", "keys": {"used": 1, "limit": 5},
                 "partitions": {"used": 1}, "users": {"used": 1},
                 "crypto_ops_this_month": {"used": 3, "limit": 100000}, "mfa_enforced": True},
}


@pytest.mark.parametrize("block", BLOCKS, ids=range(len(BLOCKS)))
def test_the_example_runs(server, monkeypatch, tmp_path, block):
    key = "skhsm_" + "a" * 43
    monkeypatch.chdir(tmp_path)
    (tmp_path / "release.bin").write_bytes(b"release")
    pages = iter([{"keys": [ANSWERS["keys"]], "next_token": "t"}, {"keys": [ANSWERS["keys"]]}])

    def answer(sent):
        name = sent.path.partition("?")[0].rsplit("/", 1)[-1]
        return 200, {}, json.dumps(next(pages) if (sent.method, name) == ("GET", "keys") else ANSWERS[name]).encode()

    server.answer = answer
    monkeypatch.setenv("SANCTIKEY_API_KEY", key)
    secret = {"SecretString": json.dumps({"api_key": key})}
    boto3 = SimpleNamespace(client=lambda _: SimpleNamespace(get_secret_value=lambda **_: secret))
    aead = SimpleNamespace(AESGCM=lambda _: SimpleNamespace(
        encrypt=lambda nonce, data, aad: data, decrypt=lambda nonce, data, aad: data))
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", aead)
    example = tmp_path / "example.py"
    example.write_text(block)
    runpy.run_path(str(example))
    assert next(pages, None) is None or "keys.list" not in block


def test_no_example_checks_with_assert():
    assert not re.search(r"(?m)^\s*assert\b", "\n".join(BLOCKS))
