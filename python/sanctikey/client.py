# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""SanctiKey SDK client: one object per account address and API key.

The API key lives in one private field. The SDK does not log it, write it to
disk or put it in an error message, and repr shows none of it.
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping
from typing import Any, NoReturn

from . import _http
from .crypto import Crypto
from .errors import APIError, ConfigError
from .keys import Keys
from .resources import Account

_ENV_API_KEY = "SANCTIKEY_API_KEY"
_HTTPS = "https://"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d{1,2}"
_MAX_REDIRECTS = 3
_HOST_SECONDS = 300


class Client:
    """The SanctiKey Custody client. Threads can share one.

    Parameters
    ----------
    base_url
        Your account's API address,
        https://api.<your-slug>.customers.hsm.sanctikey.com.
    api_key
        The API key. Only when it is None is SANCTIKEY_API_KEY read. It is read
        once: for another key, make another client.
    timeout
        The longest wait, in seconds, for each step on the network: to connect,
        to send, and for each part of the answer. It is not a limit for the
        whole call, and a read is sent up to four times.
    preferred_region
        The region asked first for an operation with a key, such as us-west-2.
        Without it, base_url is asked first.

    Raises
    ------
    ConfigError
        No API key, a malformed one, or another argument that cannot be used.
    """

    # Unbound, so that mock.create_autospec(Client) shows the groups; __init__ sets the real ones.
    keys: Keys = Keys.__new__(Keys)
    crypto: Crypto = Crypto.__new__(Crypto)
    account: Account = Account.__new__(Account)

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        timeout: float = 30.0,
        preferred_region: str | None = None,
    ) -> None:
        label = r"[a-z0-9_-]{1,63}"
        if not re.fullmatch(rf"{_HTTPS}{label}(\.{label})*(:\d+)?(/[\w./~-]*)?", base_url or "", re.ASCII | re.I):
            raise ConfigError("base_url must be an https:// address")
        if not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
            raise ConfigError("timeout must be more than 0 and at most 3600 seconds")
        key = os.environ.get(_ENV_API_KEY) if api_key is None else api_key
        if not key:
            raise ConfigError(f"no API key: pass api_key= or set {_ENV_API_KEY}")
        # http.client prints a header it refuses, so a line ending in the key must stop here.
        if not re.fullmatch(r"skhsm_[\w-]+", key, re.ASCII):
            raise ConfigError("API key must be a skhsm_ token")
        host, slash, rest = base_url[len(_HTTPS):].rstrip("/").partition("/")
        self._address = host.lower() + slash + rest
        if regional := re.fullmatch(rf"{_REGION}(?:-direct)?\.(api\..+)", self._address):
            raise ConfigError(
                f"base_url names one region: use {_HTTPS + regional[1]}, and preferred_region= "
                "to ask for a region")
        if preferred_region is not None and not re.fullmatch(_REGION, preferred_region):
            raise ConfigError("preferred_region must be a region name such as us-west-2")
        self._base_url = _HTTPS + self._address
        self._first_url = f"{_HTTPS}{preferred_region}.{self._address}" if preferred_region else self._base_url
        self._hosts: dict[str, tuple[str, float]] = {}  # key id -> the address that serves it, until when
        self.__api_key = key
        self._timeout = timeout

        self.keys = Keys(self)
        self.crypto = Crypto(self)
        self.account = Account(self)

    # -- internal call surface used by the resource groups ------------------
    def _call(self, method: str, path: str, *, body: dict[str, Any] | None = None,
              query: dict[str, str] | None = None, idempotent: bool = False,
              key_id: str = "", needs: Mapping[str, type] | None = None) -> dict[str, Any]:
        """Send one call. A `key_id` marks one that any region holding the key can serve."""
        base, until = self._hosts.get(key_id, ("", 0.0))
        if until <= time.monotonic():
            base = self._first_url if key_id else self._base_url
        for _ in range(_MAX_REDIRECTS + 1):
            try:
                return _http.request(
                    base_url=base, api_key=self.__api_key, method=method,
                    path=path, body=body, query=query, timeout=self._timeout,
                    idempotent=idempotent, needs=needs)
            except _http.Redirected as exc:
                target = self._inside(exc, path) if key_id else None
                if target is None:
                    raise
                base = target
            except APIError as exc:
                if base == self._base_url or 0 < exc.status < 500:
                    raise
                base = self._base_url
                if exc.may_have_run:  # so only the next call goes to the own host
                    self._hosts[key_id] = (base, time.monotonic() + _HOST_SECONDS)
                    raise
            self._hosts[key_id] = (base, time.monotonic() + _HOST_SECONDS)
        raise APIError(307, "too_many_redirects", "no region that holds the key could be reached")

    def _inside(self, redirect: _http.Redirected, path: str) -> str | None:
        """The address a redirect may lead the API key to, or None to refuse it.

        Allowed is the same path over HTTPS, on this client's own host or one
        label below it. The whole address must match.
        """
        own = rf"{_HTTPS}(?:[a-z0-9-]+\.)?{re.escape(self._address)}"
        match = re.fullmatch(rf"({own}){re.escape(path)}", redirect.location)
        return match[1] if match and redirect.status == 307 else None

    def __repr__(self) -> str:
        return f"Client(base_url={self._base_url!r}, api_key={_http.MASKED!r})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("a Client holds an API key, so it cannot be pickled or copied")
