# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""A fake server under urllib: redirects and errors run through the real standard library."""
from __future__ import annotations

import http.client
import io
from types import SimpleNamespace

import pytest

from sanctikey import _http


@pytest.fixture
def server(monkeypatch):
    """Set ``server.answer(sent) -> (status, headers, body)``; read ``server.requests``.
    No connection opens to a host in ``server.dead``."""
    fake = SimpleNamespace(requests=[], answer=None, dead=set())

    class Connection:
        sock = None

        def __init__(self, host, **_):
            self.host = host

        def set_debuglevel(self, _):
            pass

        def request(self, method, path, body=None, headers=None, **_):
            if self.host in fake.dead:
                raise _http.NotConnected
            self.sent = SimpleNamespace(method=method, host=self.host, path=path, headers=headers, body=body)

        def getresponse(self):
            fake.requests.append(self.sent)
            status, headers, body = fake.answer(self.sent)
            head = "".join(f"{k}: {v}\r\n" for k, v in {**headers, "Content-Length": len(body)}.items())
            raw = f"HTTP/1.1 {status} X\r\n{head}\r\n".encode() + body
            response = http.client.HTTPResponse(SimpleNamespace(makefile=lambda *_: io.BytesIO(raw)))
            response.begin()
            return response

        def close(self):
            pass

    monkeypatch.setattr(_http, "_Connection", Connection)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    return fake
