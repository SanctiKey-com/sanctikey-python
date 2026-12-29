# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""SanctiKey SDK errors.

No message or attribute here holds your API key. It is masked before an error
is built.
"""
from __future__ import annotations


class SanctiKeyError(Exception):
    """Base for every SDK error."""


class ConfigError(SanctiKeyError):
    """The client cannot be made.

    There is no API key, it is malformed, or the address is one the SDK does not
    use.
    """


class ValidationError(SanctiKeyError):
    """An argument was refused before anything was sent."""


class APIError(SanctiKeyError):
    """The API refused or failed a request, or no usable answer arrived.

    Attributes
    ----------
    status
        The HTTP status, or 0 when no usable answer arrived.
    code
        With status 0: "name_not_found", "certificate", "timeout",
        "connection_failed" or "bad_answer". Otherwise the API's own code, or
        None, because the API sends a code with some refusals only.
    message
        What the API says, or what went wrong on the way.
    fields
        The arguments the API refused, each with the reason.
    retry_after
        The seconds the answer asks you to wait, or None.
    may_have_run
        True when the request may have taken effect although you have no result:
        look before you send it again. False when it was refused or never sent.
        After a 409 on a change to a key, read the key: an earlier attempt may
        have worked, or a part of this one.
    """

    def __init__(self, status: int, code: str | None, message: str) -> None:
        super().__init__(status, code, message)
        self.status = status
        self.code = code
        self.message = message
        self.fields: dict[str, str] = {}
        self.retry_after: int | None = None
        self.may_have_run = status in (0, 408) or status >= 500

    def __str__(self) -> str:
        fields = "".join(f" {name}: {reason}" for name, reason in self.fields.items())
        return f"[{self.status}] {f'{self.code}: ' if self.code else ''}{self.message}{fields}"


class AuthError(APIError):
    """401 or 403: refused.

    The API key is unknown, revoked, expired or lacks the scope, its owner has
    no access to the key or partition, the account is suspended or not yet set
    up, or the firewall refused the caller's country or the rate of its IP
    address. The API does not always say which, so do not replace an API key on
    this error alone.
    """


class NotFoundError(APIError):
    """404: there is no such key or resource."""


class RateLimitError(APIError):
    """429: too many requests in a second, or the month's operations are used up.

    Only the message tells them apart: it names the quota or the limit when
    waiting a moment does not help.
    """
