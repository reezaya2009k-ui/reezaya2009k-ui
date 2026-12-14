# Security Policy

## What this project is — and is not

Blockchain Core Lab is an **educational model**. It is not production
software, not a cryptocurrency and not safe for anything of value:

- Wallet signatures use HMAC-SHA256, a symmetric scheme. Anyone holding a
  wallet secret can sign as that wallet, and third parties cannot verify
  signatures without the secret. Real chains use asymmetric signatures
  (ECDSA/Ed25519) for exactly this reason.
- It is a single node with no networking or distributed consensus.
- Wallet files store the signing secret in plain JSON.

Please do not deploy it, put real assets on it, or reuse its wallet secrets
anywhere else.

## Reporting an issue

If you find a bug that breaks the project's own stated guarantees — for
example, a tampered chain that `validate` accepts, a double-spend the
pending pool allows, or a forged `SYSTEM` transfer through the public API —
please report it so it can be fixed and covered by a test:

- Open a GitHub issue describing the steps to reproduce, or
- Message the maintainer on Telegram: [@Mmd_9946](https://t.me/Mmd_9946)

Since nothing of value should ever depend on this code, public issues are
fine; there is no embargo process. Reports that teach something are
genuinely welcome.

## Supported versions

Only the latest version on the main branch is maintained.
