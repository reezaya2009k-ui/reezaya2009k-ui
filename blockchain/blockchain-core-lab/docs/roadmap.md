# Roadmap

Where this project honestly stands, and what would make it better. Items are
ordered by learning value, not by hype.

## Done (v0.1.0)

- Blocks, hash linking and a genesis allocation
- Transactions with an educational HMAC wallet
- Merkle roots and inclusion proofs
- Proof-of-work mining with configurable difficulty
- Pending-pool rules: no overspend, no double-spend, no forged `SYSTEM`
  transfers
- Full-chain validation with human-readable errors
- JSON persistence that refuses tampered files
- CLI: `demo`, `wallet`, `init`, `transfer`, `mine`, `balance`, `show`,
  `validate`
- `unittest` suite covering all of the above

## Next

1. **Real signatures (Ed25519).** The biggest gap. Replacing HMAC with
   asymmetric keys makes signatures publicly verifiable and lets
   `validate()` check authenticity — the property real chains rely on. This
   likely means one small, well-audited dependency or a clearly-marked
   pure-Python teaching implementation.
2. **Difficulty adjustment.** Retarget difficulty every N blocks based on
   actual block times, the way Bitcoin does, with tests using injected
   timestamps.
3. **Integer minor units.** Replace float amounts with integer smallest
   units to remove floating-point rounding from money math.
4. **Reward schedule.** Halving or a capped supply, so issuance is a rule
   worth validating rather than a constant.
5. **A tiny HTTP node.** Two processes exchanging blocks over localhost and
   resolving forks by longest valid chain — still educational, but it
   introduces real consensus questions.
6. **UTXO variant.** An alternative branch or module modeling Bitcoin's
   unspent-output accounting next to the current account model, for
   comparison.

## Explicitly not planned

- Real-money use, mainnet anything, or security claims. This is a lab.
- A token, ICO or investment framing of any kind.
- Framework rewrites that hide the mechanics this project exists to show.

Suggestions that fit the teaching goal are welcome — see
[../CONTRIBUTING.md](../CONTRIBUTING.md).
