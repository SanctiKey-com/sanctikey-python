<!-- Copyright (c) 2026 SanctiKey, LLC.
     SPDX-License-Identifier: Apache-2.0 -->

# SanctiKey Custody for Python

SanctiKey Custody is a REST API and a web console over AWS KMS keys, in an AWS
account that is yours alone. This repository holds two packages for it:

| Package | What it is |
|---|---|
| [`sanctikey`](python/README.md) | the Python SDK: create keys, encrypt, decrypt, sign and verify |
| [`sanctikey-mcp`](mcp/README.md) | an MCP server that lets an AI assistant use the SDK |

Both need a SanctiKey Custody account. **Accounts are not open to the public yet.**
See [sanctikey.com](https://sanctikey.com).

- **Report a vulnerability** in private, never in a public issue: see
  [SECURITY.md](SECURITY.md).
- **Changes** are in [CHANGELOG.md](CHANGELOG.md).
- **Licence:** Apache-2.0, see [LICENSE](LICENSE).
