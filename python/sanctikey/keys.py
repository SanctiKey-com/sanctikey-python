# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Key lifecycle operations, one method per route.

The scope named in each method is the one the API key needs. The API checks it;
the SDK does not.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import _http

if TYPE_CHECKING:
    from .client import Client


class Keys:
    """Key lifecycle. Obtain via client.keys.

    Every method raises AuthError when the request is refused, NotFoundError
    when the key does not exist and APIError for any other failure. Reads are
    repeated up to three times; a change is sent once.
    """

    def __init__(self, client: "Client") -> None:
        self._c = client

    def create(self, *, key_spec: str, key_usage: str,
               description: str | None = None,
               partition_id: str | None = None,
               idempotency_token: str | None = None) -> dict[str, Any]:
        """Create a key. It takes one of your plan's key slots.

        Route: POST /v1/keys
        Scope: keys:create

        When the answer is lost (APIError.may_have_run is true), the key may
        exist. With a token, make the same call again: the API then returns the
        first key. Without one, look through list() before you try again.

        Parameters
        ----------
        key_spec
            "SYMMETRIC_DEFAULT", "RSA_2048", "RSA_3072", "RSA_4096",
            "ECC_NIST_P256", "ECC_NIST_P384" or "ECC_NIST_P521".
        key_usage
            "SIGN_VERIFY" or "ENCRYPT_DECRYPT". A symmetric key only encrypts,
            an elliptic-curve key only signs, and an RSA key does the one you
            choose.
        description
            Optional text stored with the key.
        partition_id
            The partition to create the key in, "default" if left out. The API
            key's owner must be a member of it.
        idempotency_token
            Your own name for this one creation: 8 to 64 letters, digits,
            hyphens and underscores. It is valid for 24 hours. Choose it before
            the first attempt and keep it for every repeat.

        Returns
        -------
        The key as a dict: key_id, key_arn, key_spec, key_usage, description,
        status, partition_id, created_at, created_by.

        Raises
        ------
        APIError
            Status 409 when no key slot is free, or when the first attempt with
            the token is still running: wait and make the same call again.
        """
        body: dict[str, Any] = {"key_spec": key_spec, "key_usage": key_usage}
        if description is not None:
            body["description"] = description
        if partition_id is not None:
            body["partition_id"] = partition_id
        if idempotency_token is not None:
            body["idempotency_token"] = idempotency_token
        return self._c._call("POST", "/v1/keys", body=body, needs={"key_id": str})

    def list(self, *, next_token: str | None = None) -> dict[str, Any]:
        """List one page of keys, those in the partitions of the API key's owner.

        Route: GET /v1/keys
        Scope: keys:read

        Parameters
        ----------
        next_token
            The value from the page before; leave it out for the first page.

        Returns
        -------
        {"keys": [...], "next_token": "..."}
            The last page has no next_token, so read it with
            page.get("next_token").
        """
        query = {"next_token": next_token} if next_token else None
        return self._c._call("GET", "/v1/keys", query=query, idempotent=True, needs={"keys": list})

    def get(self, key_id: str) -> dict[str, Any]:
        """Fetch one key's metadata, in the shape create() returns.

        Route: GET /v1/keys/{key_id}
        Scope: keys:read
        """
        return self._c._call("GET", f"/v1/keys/{_http.segment(key_id)}", idempotent=True, needs={"key_id": str})

    def public_key(self, key_id: str) -> dict[str, Any]:
        """Fetch the public key of an RSA or elliptic-curve key.

        Route: GET /v1/keys/{key_id}/public-key
        Scope: keys:read

        Returns
        -------
        {"key_id", "public_key_pem", "algorithms"}
            The signing or encryption algorithms the key takes.
        """
        return self._c._call("GET", f"/v1/keys/{_http.segment(key_id)}/public-key", idempotent=True,
                             needs={"public_key_pem": str})

    def delete(self, key_id: str) -> dict[str, Any]:
        """Schedule a key for deletion.

        It stops working at once and is destroyed after 30 days or, when it has
        copies in other regions, later. Until then it keeps its key slot, and
        cancel_deletion() brings it back.

        Route: DELETE /v1/keys/{key_id}
        Scope: keys:delete

        Returns
        -------
        {"key_id", "status", "pending_window_days", "deletion_date"}
            deletion_date is left out while copies of the key are being deleted.

        Raises
        ------
        APIError
            Status 409 when the key is already scheduled for deletion, or
            belongs to a certificate authority with valid certificates.
        """
        return self._c._call("DELETE", f"/v1/keys/{_http.segment(key_id)}", needs={"key_id": str})

    def cancel_deletion(self, key_id: str) -> dict[str, Any]:
        """Bring back a key that is scheduled for deletion.

        Route: POST /v1/keys/{key_id}/cancel-deletion
        Scope: keys:delete

        Returns
        -------
        The key as create() returns it, with regions_pending_deletion,
        regions_restoring and regions_removed: the regions whose copy of the key
        is not back yet, or not coming back.

        Raises
        ------
        APIError
            Status 409 when the key is not scheduled for deletion.
        """
        return self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/cancel-deletion", needs={"key_id": str})

    def assign_partition(self, key_id: str, *, partition_id: str) -> dict[str, Any]:
        """Move a key out of the "default" partition.

        This works once for a key and cannot be undone.

        Route: PUT /v1/keys/{key_id}/partition
        Scope: keys:create

        Parameters
        ----------
        key_id
            The key to move.
        partition_id
            The partition to move it to. The API key's owner must be a member of
            both.

        Returns
        -------
        {"key_id", "partition_id"}

        Raises
        ------
        APIError
            Status 409 when the key was already moved.
        """
        return self._c._call("PUT", f"/v1/keys/{_http.segment(key_id)}/partition",
                             body={"partition_id": partition_id}, needs={"key_id": str})
