# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Crypto operations, one method per route.

Each is sent once and never repeated by the SDK.

Your own data (a plaintext, a message) goes in and comes back as bytes. A binary
value in an answer (ciphertext_blob, signature, the fields of a data key) is
base64 text as the API sends it, and goes back in as that text.
"""
from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from . import _http
from .errors import APIError, ValidationError

if TYPE_CHECKING:
    from .client import Client

# Refused here before a call; the API has the last word.
_SIGN_CAP = 65536
_ENCRYPT_CAP = 4096


def _data(name: str, data: bytes, cap: int, larger: str) -> str:
    """Your data as the base64 text the API takes."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError(f"{name} must be bytes")
    if not 1 <= len(data) <= cap:
        raise ValidationError(f"{name} must be 1 to {cap:,} bytes; for more, {larger}")
    return base64.b64encode(data).decode()


def _message(message: bytes) -> str:
    return _data("message", message, _SIGN_CAP, "hash it and use message_type='DIGEST'")


def _text(name: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be the base64 text the API returned, not bytes")
    return value


class Crypto:
    """Cryptographic operations. Obtain via client.crypto.

    Your own data is bytes. A binary value in an answer is base64 text, and goes
    back in as that text. Every method raises AuthError when the request is
    refused and APIError for any other failure.
    """

    def __init__(self, client: "Client") -> None:
        self._c = client

    def encrypt(self, key_id: str, plaintext: bytes, *,
                encryption_context: dict[str, str] | None = None,
                encryption_algorithm: str | None = None) -> dict[str, Any]:
        """Encrypt data under a key.

        Route: POST /v1/keys/{key_id}/encrypt
        Scope: crypto:encrypt

        Parameters
        ----------
        key_id
            An ENCRYPT_DECRYPT key id.
        plaintext
            The bytes to encrypt: 1 to 4,096 for a symmetric key, and less for
            an RSA key. For more, use generate_data_key().
        encryption_context
            Names and values bound to the ciphertext, symmetric keys only. They
            are not secret, and decrypt() fails without the same ones.
        encryption_algorithm
            Required for an RSA key and refused for a symmetric one:
            "RSAES_OAEP_SHA_256" or "RSAES_OAEP_SHA_1". decrypt() needs the same
            value.

        Returns
        -------
        {"key_id", "ciphertext_blob", "key_version"}
            Store ciphertext_blob, a base64 text, to decrypt later.

        Raises
        ------
        ValidationError
            plaintext is empty or over 4,096 bytes.
        """
        body: dict[str, Any] = {
            "plaintext": _data("plaintext", plaintext, _ENCRYPT_CAP, "use generate_data_key")}
        if encryption_context:
            body["encryption_context"] = encryption_context
        if encryption_algorithm:
            body["encryption_algorithm"] = encryption_algorithm
        return self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/encrypt", body=body, key_id=key_id,
                             needs={"ciphertext_blob": str})

    def decrypt(self, key_id: str, ciphertext_blob: str, *,
                encryption_context: dict[str, str] | None = None,
                encryption_algorithm: str | None = None) -> bytes:
        """Decrypt a ciphertext, or unwrap a data key.

        Route: POST /v1/keys/{key_id}/decrypt
        Scope: crypto:decrypt

        Parameters
        ----------
        key_id
            The key the data was encrypted under.
        ciphertext_blob
            The base64 text from encrypt(), re_encrypt() or generate_data_key().
        encryption_context
            The same names and values as at the encryption, if there were any.
        encryption_algorithm
            For an RSA key, the algorithm passed to encrypt().

        Returns
        -------
        The plaintext as bytes.

        Raises
        ------
        ValidationError
            ciphertext_blob is not text.
        """
        body: dict[str, Any] = {"ciphertext_blob": _text("ciphertext_blob", ciphertext_blob)}
        if encryption_context:
            body["encryption_context"] = encryption_context
        if encryption_algorithm:
            body["encryption_algorithm"] = encryption_algorithm
        resp = self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/decrypt", body=body, key_id=key_id,
                             needs={"plaintext": str})
        try:
            return base64.b64decode(resp["plaintext"], validate=True)
        except ValueError:
            raise APIError(0, "bad_answer", "the plaintext in the answer is not base64") from None

    def sign(self, key_id: str, message: bytes, *, signing_algorithm: str,
             message_type: str = "RAW") -> dict[str, Any]:
        """Sign a message of up to 65,536 bytes, or the digest of a larger one.

        Route: POST /v1/keys/{key_id}/sign
        Scope: crypto:sign

        Parameters
        ----------
        key_id
            A SIGN_VERIFY key id.
        message
            The bytes to sign, 1 to 65,536. With message_type="DIGEST", the
            digest itself: its raw bytes, not the hex text, made with the hash
            the algorithm names.
        signing_algorithm
            One the key's type takes, for example "RSASSA_PSS_SHA_256" or
            "ECDSA_SHA_256". keys.public_key lists them.
        message_type
            "RAW" (the service hashes the message) or "DIGEST" (you did).

        Returns
        -------
        {"key_id", "signature", "signing_algorithm"}
            The signature is base64 text. Decoded, an ECDSA signature is in DER
            form.

        Raises
        ------
        ValidationError
            message is empty or over 65,536 bytes.
        """
        body = {"message": _message(message), "signing_algorithm": signing_algorithm,
                "message_type": message_type}
        return self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/sign", body=body, key_id=key_id,
                             needs={"signature": str})

    def verify(self, key_id: str, message: bytes, signature: str, *,
               signing_algorithm: str, message_type: str = "RAW") -> bool:
        """Verify a signature.

        Route: POST /v1/keys/{key_id}/verify
        Scope: crypto:verify

        Parameters
        ----------
        key_id
            The key that signed the message.
        message
            The bytes that were signed, or their digest if
            message_type="DIGEST".
        signature
            The base64 text from sign().
        signing_algorithm
            The algorithm used to sign.
        message_type
            "RAW" or "DIGEST", as when it was signed.

        Returns
        -------
        True if the signature is valid, False if it is not. Check the result: a
        signature that is not valid raises nothing.

        Raises
        ------
        ValidationError
            signature is not text, or message is empty or over 65,536 bytes.
        """
        body = {"message": _message(message), "signature": _text("signature", signature),
                "signing_algorithm": signing_algorithm, "message_type": message_type}
        resp = self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/verify", body=body, key_id=key_id,
                             needs={"signature_valid": bool})
        return resp["signature_valid"] is True

    def re_encrypt(self, key_id: str, ciphertext_blob: str, *,
                   destination_key_id: str,
                   source_encryption_context: dict[str, str] | None = None,
                   destination_encryption_context: dict[str, str] | None = None,
                   source_encryption_algorithm: str | None = None,
                   destination_encryption_algorithm: str | None = None) -> dict[str, Any]:
        """Move a ciphertext from one key to another.

        The plaintext is not returned.

        Route: POST /v1/keys/{key_id}/re-encrypt
        Scope: crypto:re-encrypt

        Parameters
        ----------
        key_id
            The key the ciphertext is under now.
        ciphertext_blob
            The base64 text to move.
        destination_key_id
            The key to encrypt under.
        source_encryption_context
            The context used at the encryption, if there was one.
        destination_encryption_context
            The context to bind to the new ciphertext, if any.
        source_encryption_algorithm
            Required if the source key is RSA.
        destination_encryption_algorithm
            Required if the destination key is RSA.

        Returns
        -------
        {"source_key_id", "destination_key_id", "ciphertext_blob"}
            The new ciphertext is base64 text.

        Raises
        ------
        ValidationError
            ciphertext_blob is not text.
        """
        body: dict[str, Any] = {"ciphertext_blob": _text("ciphertext_blob", ciphertext_blob),
                                "destination_key_id": destination_key_id}
        if source_encryption_context:
            body["source_encryption_context"] = source_encryption_context
        if destination_encryption_context:
            body["destination_encryption_context"] = destination_encryption_context
        if source_encryption_algorithm:
            body["source_encryption_algorithm"] = source_encryption_algorithm
        if destination_encryption_algorithm:
            body["destination_encryption_algorithm"] = destination_encryption_algorithm
        return self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/re-encrypt", body=body, key_id=key_id,
                             needs={"ciphertext_blob": str})

    def generate_data_key(self, key_id: str, *, key_spec: str = "AES_256",
                          encryption_context: dict[str, str] | None = None) -> dict[str, Any]:
        """Generate a data key for envelope encryption.

        Route: POST /v1/keys/{key_id}/generate-data-key
        Scope: crypto:generate-data-key

        Parameters
        ----------
        key_id
            A symmetric ENCRYPT_DECRYPT key to wrap the data key under.
        key_spec
            "AES_256" (default) or "AES_128".
        encryption_context
            Names and values bound to the wrapped data key. decrypt() fails
            without the same ones.

        Returns
        -------
        {"key_id", "plaintext", "ciphertext_blob", "key_spec"}
            "plaintext" is the data key and "ciphertext_blob" the wrapped one,
            both base64 text. Encrypt on your side with the first, then drop it.
            Store the second and unwrap it with decrypt().
        """
        body: dict[str, Any] = {"key_spec": key_spec}
        if encryption_context:
            body["encryption_context"] = encryption_context
        return self._c._call("POST", f"/v1/keys/{_http.segment(key_id)}/generate-data-key", body=body, key_id=key_id,
                             needs={"plaintext": str, "ciphertext_blob": str})
