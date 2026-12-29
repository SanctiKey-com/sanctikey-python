# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""The HTTPS transport, on the standard library.

One place for the Authorization header, the TLS settings, the errors and the
retries. It follows no redirect: Client._call decides on that. The API key is
used only as the Authorization header and is masked in every error.
"""
from __future__ import annotations

import http.client
import json
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from . import __version__
from .errors import APIError, AuthError, ConfigError, NotFoundError, RateLimitError, ValidationError

MASKED = "skhsm_****"
_MAX_RETRIES = 3
_BACKOFF_BASE = 0.5
_MAX_WAIT = 30
_MAX_ANSWER = 4 * 1024 * 1024

# What urllib and json raise when no usable answer arrives.
_FAILURES = (OSError, http.client.HTTPException, ValueError, RecursionError)
_KINDS: tuple[tuple[Any, str, str], ...] = (
    (ssl.SSLCertVerificationError, "certificate", "the server's certificate was refused"),
    (socket.gaierror, "name_not_found", "the host name was not found"),
    (TimeoutError, "timeout", "no answer arrived in time"),
    ((ValueError, RecursionError), "bad_answer", "the answer was not what the API sends"),
    (object, "connection_failed", "the connection failed"),
)


class NotConnected(OSError):
    """No connection was opened.

    Nothing was sent, so the request may go to another host.
    """


class _Connection(http.client.HTTPSConnection):
    def connect(self) -> None:
        try:
            super().connect()
        except OSError as exc:
            raise NotConnected from exc


class _Https(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        # Its own context: the default one of http.client can be replaced by any code in the process.
        context = ssl.create_default_context()
        # max: a host whose OpenSSL policy asks for more keeps it.
        context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        return self.do_open(_Connection, req, context=context)


class Redirected(APIError):
    """A 3xx, with the address it named.

    Only Client._inside decides whether that is asked.
    """

    location = ""


# Not build_opener: it adds handlers for http, ftp, files and redirects.
_OPENER = urllib.request.OpenerDirector()
_PROXIES = {scheme: url for scheme, url in urllib.request.getproxies().items() if scheme == "https"}
for _handler in (_Https(), urllib.request.ProxyHandler(_PROXIES),
                 urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
    _OPENER.add_handler(_handler)


def segment(value: str) -> str:
    """An id as one path segment, so it can never name another route."""
    if not isinstance(value, str) or value in ("", ".", ".."):  # escaping leaves these as they are
        raise ValidationError("an id must be text, and not empty, '.' or '..'")
    return urllib.parse.quote(value, safe="")


def _object(response: Any, needs: Mapping[str, type]) -> dict[str, Any]:
    raw = response.read(_MAX_ANSWER + 1)
    answer = json.loads(raw) if len(raw) <= _MAX_ANSWER else None
    if not isinstance(answer, dict) or any(
            not isinstance(answer.get(k), v) or answer[k] == "" for k, v in needs.items()):
        raise ValueError
    return answer


def _host(location: str) -> str:
    try:
        return urllib.parse.urlsplit(location).hostname or "a path"
    except ValueError:
        return "an address that cannot be read"


def _refused(exc: urllib.error.HTTPError, api_key: str) -> APIError:
    """The error for a status outside 2xx."""
    def clean(value: Any) -> str:
        return str(value or "").replace(api_key, MASKED)

    if 300 <= exc.code < 400:
        location = clean(exc.headers.get("Location"))
        redirected = Redirected(exc.code, "redirect_refused", f"refused a redirect to {_host(location)}")
        redirected.location = location
        return redirected
    try:
        body = _object(exc, {})
    except _FAILURES:
        body = {}
    kind = {401: AuthError, 403: AuthError, 404: NotFoundError, 429: RateLimitError}.get(exc.code, APIError)
    error = kind(exc.code, clean(body.get("code")) or None, clean(body.get("message")))
    fields = body.get("fields")
    error.fields = {clean(f.get("field")): clean(f.get("message"))
                    for f in (fields if isinstance(fields, list) else ()) if isinstance(f, dict)}
    wait = exc.headers.get("Retry-After") or ""
    error.retry_after = int(wait) if re.fullmatch("[0-9]{1,9}", wait) else None
    return error


def _no_answer(exc: BaseException) -> APIError:
    cause: Any = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    sent = not isinstance(cause, NotConnected)
    cause = cause if sent else cause.__cause__
    code, text = next(kind[1:] for kind in _KINDS if isinstance(cause, kind[0]))
    error = APIError(0, code, f"{text}; {'the request may have run' if sent else 'nothing was sent'}")
    error.may_have_run = sent
    return error


def request(
    *,
    base_url: str,
    api_key: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    query: dict[str, str] | None = None,
    timeout: float = 30.0,
    idempotent: bool = False,
    needs: Mapping[str, type] | None = None,
) -> dict[str, Any]:
    """Send one request. `needs` holds the fields the answer must have, with their types."""
    url = base_url.rstrip("/") + path
    if not url.startswith("https://"):
        raise ConfigError("only an https:// address is used")
    if query:
        url = f"{url}?{urllib.parse.urlencode(query)}"
    payload = json.dumps(body).encode() if body is not None else None

    headers = {
        "Authorization": f"Bearer {api_key}",  # the ONLY use of the key
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"sanctikey-python/{__version__}",
    }

    for attempt in range(_MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=payload, method=method, headers=headers)
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                return _object(resp, needs or {})
        except urllib.error.HTTPError as exc:
            error = _refused(exc, api_key)
        except _FAILURES as exc:
            error = _no_answer(exc)
        wait = error.retry_after or _BACKOFF_BASE * 2 ** attempt * random.uniform(0.5, 1)
        if not idempotent or error.status not in (0, 429) or attempt == _MAX_RETRIES or wait > _MAX_WAIT:
            break
        time.sleep(wait)
    raise error  # outside the except blocks, so that no answer hangs on the error
