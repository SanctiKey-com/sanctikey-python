<!-- Copyright (c) 2026 SanctiKey, LLC.
     SPDX-License-Identifier: Apache-2.0 -->

# sanctikey-mcp: SanctiKey Custody tools for an AI assistant

An MCP server over the
[SanctiKey Python SDK](https://github.com/SanctiKey-com/sanctikey-python/tree/main/python).
Your assistant starts it on your machine and talks to it over standard input and
output. It opens no port.

## Install

```bash
pip install sanctikey-mcp==0.1.0
```

This also installs the SDK, `sanctikey`, in the same version. To lock both by
digest, take the two lines from the
[release page](https://github.com/SanctiKey-com/sanctikey-python/releases/tag/v0.1.0)
into a file and run `pip install --require-hashes -r <file>`.

## Start

```json
{
  "mcpServers": {
    "sanctikey": {
      "command": "sanctikey_mcp",
      "args": ["--base-url", "https://api.acme.customers.hsm.sanctikey.com"],
      "env": { "SANCTIKEY_API_KEY": "${SANCTIKEY_API_KEY}" }
    }
  }
}
```

Put your own slug in place of `acme`. If you installed into a virtual
environment, give the full path of `sanctikey_mcp` as the command.

## The API key

The server takes its API key from the `SANCTIKEY_API_KEY` environment variable
and from nowhere else. The weak place is your assistant's configuration file,
because anyone who reads a key there can use it as far as its scopes allow. In
this order:

1. **Refer to your environment**, as above. Claude Code fills in
   `${SANCTIKEY_API_KEY}` from the environment it was started in. Other assistants
   have their own form: look for environment variables in their documentation. The
   SDK's README shows how to set the variable without leaving the key in the shell's
   history.
2. **Let the assistant ask for it.** VS Code, for example, can ask for a value with a
   hidden prompt (`inputs` with `"password": true`).
3. **Write the key into the file** only if neither works. Make the file readable by you
   alone and never commit it.

An API key belongs to the user who made it, can never do more than that user may, and
expires after one year. If it leaked, revoke it in the console: it stops working within
seconds. The server never shows the key in an answer, an error or a log.

## Tools

| Tool | Does | Flag | Scope the API key needs |
|---|---|---|---|
| `list_keys` | lists the keys its user can reach | none | `keys:read` |
| `get_key` | shows one key's type, usage and status | none | `keys:read` |
| `get_overview` | shows usage and limits | none | `account:read` |
| `sign` | signs a text | `--allow-sign` | `crypto:sign` |
| `verify` | checks the signature of a text | `--allow-verify` | `crypto:verify` |
| `encrypt` | encrypts a text of up to 4,096 bytes, less with an RSA key | `--allow-encrypt` | `crypto:encrypt` |
| `decrypt` | decrypts, and shows the result to the assistant | `--allow-decrypt` | `crypto:decrypt` |
| `re_encrypt` | moves a ciphertext to another key | `--allow-re-encrypt` | `crypto:re-encrypt` |

A tool that uses a key is off until you give its flag, and an unknown flag stops
the start. No tool creates, deletes or exports a key, and none makes a data key.
**`decrypt` also unwraps a data key**: with `--allow-decrypt`, the assistant can
read any data whose wrapped data key it can see.

The tools take text and no binary data or digest. A decrypted result that is not
text comes back as base64.

## Before you turn a tool on

- The flags limit this server only. The scopes of the API key are what the
  service enforces, and an assistant that can run commands on your machine can
  use the key without this server. Create a key for the assistant with only the
  scopes it needs.
- An assistant can be misled by what it reads, and a key's description can be
  written by anyone who may create keys in your account. Keep your assistant
  asking you before each call of `sign`, `decrypt` and `re_encrypt`, and read the
  whole request.
- A flag covers every key the API key can use. `sign` signs any text, and that
  text can be a sign-in token, a release or an order. A signature cannot be taken
  back. Do not turn `sign` on for an API key that can use a key other systems
  trust.
- What `decrypt` returns becomes part of the conversation, and goes where your
  assistant sends conversations. An assistant that can also browse or send mail
  can pass it on. `re_encrypt` lets everyone who may use the second key read the
  data.
- An encryption context is needed again to decrypt. If the assistant chose one,
  keep it with the ciphertext.
- Every operation spends units of your plan's monthly pool, and the server does not
  limit how often a tool is called. When the pool is empty, operations stop for your
  whole account. Use an API key of a user for whom an administrator has set an
  operations limit.
