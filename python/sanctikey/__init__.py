# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""SanctiKey SDK - typed client for the SanctiKey Custody API.

    from sanctikey import Client
    hsm = Client(base_url="https://api.<your-slug>.customers.hsm.sanctikey.com")  # key from SANCTIKEY_API_KEY
"""
__version__ = "0.1.0"  # before the imports: the transport sends it

from .client import Client
from .errors import (
    APIError,
    AuthError,
    ConfigError,
    NotFoundError,
    RateLimitError,
    SanctiKeyError,
    ValidationError,
)

__all__ = [
    "Client",
    "SanctiKeyError",
    "ConfigError",
    "APIError",
    "AuthError",
    "NotFoundError",
    "RateLimitError",
    "ValidationError",
]
