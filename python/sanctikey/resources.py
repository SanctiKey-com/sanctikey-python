# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Account overview."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .client import Client


class Account:
    """Account overview. Obtain via client.account."""

    def __init__(self, client: "Client") -> None:
        self._c = client

    def get(self) -> dict[str, Any]:
        """Fetch the account's usage and limits.

        Route: GET /v1/account/overview
        Scope: account:read

        Returns
        -------
        {"keys", "partitions", "users", "crypto_ops_this_month"}
            Each holds "used" and, where there is one, "limit". Use it to check
            headroom before creating keys.

        Raises
        ------
        AuthError
            The request was refused, for example for a missing scope.
        """
        return self._c._call("GET", "/v1/account/overview", idempotent=True)
