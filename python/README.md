<!-- Copyright (c) 2026 SanctiKey, LLC.
     SPDX-License-Identifier: Apache-2.0 -->

# sanctikey: Python SDK for SanctiKey Custody

SanctiKey Custody is a REST API and a web console over AWS KMS keys. The keys
live in AWS KMS, in an AWS account that is yours alone, and the key material
does not leave KMS. What you send to `encrypt`, what `decrypt` returns and the
data keys from `generate_data_key` pass through the API in that account.

This SDK calls that API from pipelines and services. It authenticates with an
API key.

- It creates, lists, reads and deletes keys, encrypts, decrypts, signs and
  verifies. See [Operations](#operations).
- It has no methods for certificates, regions and failover. Use the console for
  those: an API key cannot be given their scopes. It also leaves out certificate
  signing requests and upload signing, which the API offers to an API key.
- It uses the Python standard library only, and it is typed.
- It repeats reads up to three times when they are throttled or get no answer. It waits
  up to 30 seconds before each repeat if the API asks for that.
  Everything else is sent once: every crypto operation, and every change to a key.

## Install

```bash
pip install sanctikey==0.1.0
```

In a pipeline, lock the file's digest. The
[release page](https://github.com/SanctiKey-com/sanctikey-python/releases/tag/v0.1.0)
has the digests and the same files. Put this line into `requirements.txt` and
run `pip install --require-hashes -r requirements.txt`:

```text
sanctikey==0.1.0 --hash=sha256:<digest from the release page>
```

Requires Python 3.12 or later.

## Your API address

Take the address of your console and put `api.` in place of `app.`. A console at
`app.<your-slug>.customers.hsm.sanctikey.com` has its API at
`https://api.<your-slug>.customers.hsm.sanctikey.com`. The examples below use
`acme` as the slug.

## Get an API key

1. Sign in to your console and go to **Profile**, **API Keys**, **Create key**.
   An API key cannot create another one.
2. Choose only the [scopes](#operations) the workload needs.
3. Copy the key at once. It is shown **once**: we store only its SHA-256 digest
   and its first characters, so nobody can show it to you again.

An API key belongs to the user who made it. It can never do more than that user
may, reaches only keys in that user's partitions, and stops when that user is
disabled or deleted. So make the key of a workload as a user set up for that
workload, not as a person who may leave.

An API key **expires after one year**, on the same date. To replace it without an
outage, create a second one, switch the workload to it, check that it works, then
revoke the first. A user can hold three active API keys unless an administrator
has set another number.

If a key has leaked, revoke it in the console. The API checks the key on every
request, so it stops working within seconds.

## Store and supply the key

The client takes the key from `api_key=`. Only if you leave that out does it read
the `SANCTIKEY_API_KEY` environment variable. It reads the key once, so for a new
key make a new `Client`.

**A service** reads the key from a secret manager when it starts. Any secret
manager works. With AWS Secrets Manager:

```python
import json

import boto3  # your own dependency

from sanctikey import Client

secret = boto3.client("secretsmanager").get_secret_value(SecretId="sanctikey/api-key")
api_key = json.loads(secret["SecretString"])["api_key"]

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com", api_key=api_key)
```

**A pipeline** takes it from the pipeline's own secret store, never from the
workflow file.

**On your own machine**, do not type the key into a command, because the shell
keeps it in its history. This line, for bash and zsh, waits for you to paste the
key and shows nothing:

```bash
read -rs SANCTIKEY_API_KEY && export SANCTIKEY_API_KEY
```

If you keep the key in a `.env` file, list that file in `.gitignore` and make it
readable by you alone (`chmod 600 .env`). The SDK does not read such a file itself.

The SDK does not log the key, write it to disk or put it in an error message, and
`repr(hsm)` shows none of it. It cannot protect the key from other code in the same
process, from tools that record local variables with a traceback, or from the debug
output of `http.client`. A `Client` refuses to be pickled or copied.

## Quick start

This creates two keys, and each takes one of your plan's key slots.

```python
from sanctikey import Client

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com")  # key from the environment

# Sign, then verify
key_id = hsm.keys.create(key_spec="ECC_NIST_P256", key_usage="SIGN_VERIFY")["key_id"]
signature = hsm.crypto.sign(key_id, b"order-42", signing_algorithm="ECDSA_SHA_256")["signature"]
if not hsm.crypto.verify(key_id, b"order-42", signature, signing_algorithm="ECDSA_SHA_256"):
    raise ValueError("the signature is not valid")

# Encrypt and decrypt with a second key
ekey = hsm.keys.create(key_spec="SYMMETRIC_DEFAULT", key_usage="ENCRYPT_DECRYPT")["key_id"]
blob = hsm.crypto.encrypt(ekey, b"secret data", encryption_context={"order": "42"})["ciphertext_blob"]
plaintext = hsm.crypto.decrypt(ekey, blob, encryption_context={"order": "42"})  # bytes
```

**Bytes and text.** Your own data goes in and comes back as `bytes`. A binary value
in an answer (`ciphertext_blob`, `signature`, the fields of a data key) is base64
text as the API sends it, and goes back in as that text.

**Encryption context.** These are names and values bound to a ciphertext: without the
same ones, `decrypt` fails, so a ciphertext cannot be passed off as another record's.
They are not secret, and only a symmetric key takes them.

To delete a key, call `hsm.keys.delete(key_id)`. The key stops working at once and is
destroyed after 30 days, or later when it has copies in other regions. Until then it
keeps its slot, and `hsm.keys.cancel_deletion(key_id)` brings it back.

## Operations

`help(hsm.crypto.encrypt)` shows a method's arguments, result and errors. Give an API
key only the scopes its workload needs: a signing service needs `crypto:sign` alone.

| Method | Does | Scope |
|---|---|---|
| `keys.create`, `keys.assign_partition` | create a key, move it to a partition | `keys:create` |
| `keys.list`, `keys.get`, `keys.public_key` | read keys; the public key as PEM | `keys:read` |
| `keys.delete`, `keys.cancel_deletion` | schedule a deletion, take it back | `keys:delete` |
| `crypto.encrypt` | up to 4,096 bytes, less with an RSA key | `crypto:encrypt` |
| `crypto.decrypt` | also unwraps a data key | `crypto:decrypt` |
| `crypto.sign` | up to 65,536 bytes, or a digest | `crypto:sign` |
| `crypto.verify` | returns `True` or `False` | `crypto:verify` |
| `crypto.re_encrypt` | move a ciphertext to another key | `crypto:re-encrypt` |
| `crypto.generate_data_key` | a data key for [larger data](#encrypt-larger-data) | `crypto:generate-data-key` |
| `account.get` | usage and limits | `account:read` |

Keys come in pages, and the last page has no `next_token`:

```python
from sanctikey import Client

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com")

token = None
while True:
    page = hsm.keys.list(next_token=token)
    for key in page["keys"]:
        print(key["key_id"], key["status"])
    token = page.get("next_token")
    if not token:
        break
```

## Sign a large file

Hash the file yourself and sign the digest. Pass the raw digest, not its hex text:

```python
import base64
import hashlib
import pathlib

from sanctikey import Client

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com")
key_id = "mrk-..."  # the id of an ECC_NIST_P256 key

with open("release.bin", "rb") as file:
    digest = hashlib.file_digest(file, "sha256").digest()
answer = hsm.crypto.sign(key_id, digest, signing_algorithm="ECDSA_SHA_256", message_type="DIGEST")
pathlib.Path("release.sig").write_bytes(base64.b64decode(answer["signature"]))
pathlib.Path("release.pub").write_text(hsm.keys.public_key(key_id)["public_key_pem"])
```

Anyone can check the file with the public key and without an account. This prints
`Verified OK`:

```bash
openssl dgst -sha256 -verify release.pub -signature release.sig release.bin
```

For an RSA key with an `RSASSA_PSS` algorithm, add `-sigopt rsa_padding_mode:pss`.

## Encrypt larger data

Encrypt the data on your side with a data key, and let your Custody key wrap that
data key. Make a new data key for each document:

```python
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # your own dependency

from sanctikey import Client

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com")
kek = "mrk-..."  # the id of a symmetric ENCRYPT_DECRYPT key
context = {"document": "invoice-42"}  # names the record, so that no other can take its place

made = hsm.crypto.generate_data_key(kek, encryption_context=context)
nonce = os.urandom(12)
ciphertext = AESGCM(base64.b64decode(made["plaintext"])).encrypt(nonce, b"a large document", None)
stored = {"wrapped_key": made["ciphertext_blob"], "nonce": nonce, "ciphertext": ciphertext}  # keep all three

# Later
data_key = hsm.crypto.decrypt(kek, stored["wrapped_key"], encryption_context=context)
document = AESGCM(data_key).decrypt(stored["nonce"], stored["ciphertext"], None)
```

`AESGCM` takes the whole document in memory and less than 2 GiB. For more, use a
tested library for encrypted streams: pieces that you encrypt one by one can be
reordered or cut off without an error.

## Errors

Every exception derives from `SanctiKeyError`.

| Exception | When | What to do |
|---|---|---|
| `ConfigError` | the client cannot be made: no API key, a malformed one, an address it does not use | correct the setting |
| `ValidationError` | an argument was refused before anything was sent | correct the call |
| `AuthError` (401, 403) | refused, see below | read `.message` |
| `NotFoundError` (404) | there is no such key | correct the id |
| `RateLimitError` (429) | too many requests in a second, or the month's operations are used up | read `.message` |
| `APIError` | any other failure; the base of the three above | see `.may_have_run` |

An `APIError` has `.status`, `.code`, `.message`, `.fields` (the arguments the API
refused, with the reasons), `.retry_after` (seconds, if the answer names them) and
`.may_have_run`.

- **`may_have_run`** is false when the request was refused or never sent. When it is
  true, the operation may have taken effect although you have no result: do not
  simply send it again if doing it twice does harm. After a 409 on a change to a key,
  read the key with `keys.get`: an earlier attempt may have worked.
- **Status 0** means that no usable answer arrived. `.code` says why:
  `name_not_found`, `certificate`, `timeout`, `connection_failed` or `bad_answer`.
- **Creating a key** takes an `idempotency_token`. Choose one before the first
  attempt; if the answer is lost, make the same call with it within 24 hours, and you
  get the first key instead of a second.
- **403** is not only a bad key. The API key is unknown, revoked, expired or lacks the
  scope; its owner has no access to that key or partition; the account is suspended or
  not yet set up; the request comes from a country the API does not serve; or your IP
  address sent more than 2,000 requests in five minutes. The API does not always say
  which.
- **429** has two meanings. More than 20 requests a second for one operation: wait a
  moment. The month's operations of the account or of the user are used up: `.message`
  names the quota or the limit, and waiting a moment does not help.

```python
import logging

from sanctikey import APIError, Client

log = logging.getLogger(__name__)
hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com")

try:
    hsm.crypto.sign("mrk-...", b"data", signing_algorithm="ECDSA_SHA_256")
except APIError as e:
    log.error("signing failed: %s, may have run: %s", e, e.may_have_run)
```

`Client(timeout=30)` limits each wait on the network: to connect, to send, and for each
part of the answer. It is not a limit for the whole call. An answer over 4 MiB is refused.

## Regions

You do not set a region. When a region does not hold the key, the API answers with the
address of one that does, and the SDK sends the request there. It sends your API key only
to your own API address and to addresses one label below it, follows at most three such
answers for a call, and keeps the address of each key for five minutes. Any other redirect
raises `APIError` with the code `redirect_refused`.

If your workload runs near one of your regions, name it, and the SDK asks it first for
operations with a key:

```python
from sanctikey import Client

hsm = Client(base_url="https://api.acme.customers.hsm.sanctikey.com",
             preferred_region="us-west-2")
```

If a region other than your API address fails during a call, the call raises, because the
operation may have run. The next calls for that key go to your API address, for five
minutes. The code `key_region_unavailable` (503) means that no region that can be reached
holds the key.

If you call the API without this SDK, expect a 307 with the address in `Location`. Check
that its host is your API address or directly below it before you send your key there.

## Good to know

- Only the names in `__all__` of the `sanctikey` package are public, with the methods shown
  by `help()`. While the version starts with 0, a new minor version may change them; the
  [changelog](https://github.com/SanctiKey-com/sanctikey-python/blob/main/CHANGELOG.md) says how.
- `sign` refuses a key that belongs to a certificate authority.
- To test your own code, `unittest.mock.create_autospec(Client, instance=True)` has the same
  methods and refuses wrong arguments.
- To run the SDK's tests, which use no network: `python -m pytest tests/ -q`
  in the `python` folder, with `pytest` installed.
