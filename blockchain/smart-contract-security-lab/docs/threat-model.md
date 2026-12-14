# Threat Model

This document describes the attacker each example assumes, what they gain,
and which assumption the secure version restores. It is a teaching aid:
real systems need a threat model covering their whole deployment, not just
five code patterns.

> [!WARNING]
> Everything here is educational. The vulnerable contracts must never be
> deployed with real funds, and the secure contracts are unaudited
> teaching examples.

## Assets and actors

**Assets:** ether held by the vault/escrow/reward pools, token balances and
total supply, and the integrity of each contract's state (who owns what,
whether a payment already happened).

**Actors:**

- **Honest users** — depositors, buyer/seller, token holders.
- **Malicious contract author** — deploys a contract whose `receive()` /
  fallback re-enters the victim, or who tricks an honest user into calling
  an attacker contract (the `tx.origin` phishing shape).
- **Block producer** — cannot forge signatures or rewrite history, but
  chooses `block.timestamp` within the protocol's tolerance window and
  orders transactions within a block.
- **The owner** — trusted for minting in the token example, but *not*
  trusted to be trick-proof; the design should not let a third party
  borrow the owner's authority.

Out of scope for this lab: compromised private keys, oracle manipulation,
governance attacks, MEV beyond timestamp drift, compiler bugs, and
economic/incentive design.

## Threats by rule

### SCS001 — Reentrancy

- **Where:** `VulnerableVault.withdraw/claimBonus`,
  `VulnerableEscrow.release/refund`, `VulnerableToken.claimReward`.
- **Attack:** the contract sends ether before recording that it did. The
  receiver's fallback calls the same function again while the old balance
  or "not yet claimed" flag is still in storage, repeating the payout
  until the contract is empty.
- **Broken assumption:** "this function runs to completion before anyone
  else can call it." External calls hand control to untrusted code.
- **Fix:** checks-effects-interactions (state first, call last) plus a
  reentrancy guard as defence in depth. A failed call reverts the whole
  transaction, so recording the effect first cannot lose user funds.

### SCS002 — `tx.origin` authorization

- **Where:** `VulnerableEscrow.release`, `VulnerableToken.mint`.
- **Attack:** `tx.origin` is whoever signed the transaction, not the
  immediate caller. The attacker gets the buyer/owner to call an attacker
  contract (a game, a claim page), which calls the victim; the
  `tx.origin` check passes because the victim *started* the transaction.
- **Broken assumption:** "the authorized account is the one talking to
  me." Only `msg.sender` says that.
- **Fix:** authorize with `msg.sender`, always.

### SCS003 — `delegatecall` to a caller-supplied target

- **Where:** `VulnerableToken.executeExtension`.
- **Attack:** `delegatecall` runs foreign code against *this* contract's
  storage. The attacker supplies a logic contract that writes to the
  `owner` slot (or mints, or self-destructs), taking over completely.
- **Broken assumption:** "extension code is friendly." With a
  caller-supplied target, the caller *is* the code.
- **Fix:** the secure token has no delegatecall surface at all. If a real
  system needs upgradeability, the implementation address must be
  controlled by a trusted role, the storage layout managed explicitly,
  and the whole mechanism audited — none of which a teaching example
  should pretend to provide.

### SCS004 — Unchecked low-level call

- **Where:** every payout in the vulnerable contracts.
- **Attack/failure:** `.call` and `.send` return `false` on failure
  instead of reverting. Ignoring the flag lets accounting move on as if a
  payment happened — funds get locked, double-counted, or released
  against a payment that never arrived. A receiver that always reverts
  can also wedge flows that assume success.
- **Broken assumption:** "sending ether either works or stops the
  transaction." Only `transfer`/checked calls behave that way.
- **Fix:** capture the success flag and `require` it, so failure reverts
  and state stays consistent and retryable.

### SCS005 — Timestamp dependence

- **Where:** `VulnerableVault.claimBonus` (parity), `VulnerableEscrow.refund`
  (exact equality), `VulnerableToken.claimReward` (hash "randomness").
- **Attack:** a block producer nudges `block.timestamp` within tolerance
  to flip parity/modulo outcomes, and anyone can precompute
  `keccak256(block.timestamp, msg.sender)` off-chain — it is not random
  to the person choosing when to transact. Exact-equality deadlines can
  also become practically unreachable, locking escrowed funds.
- **Broken assumption:** "`block.timestamp` is a neutral clock and a
  source of entropy." It is neither.
- **Fix:** fixed rewards instead of timestamp-derived ones; deadlines as
  "at or after" (`>=`) with windows measured in hours or days, where
  seconds of drift cannot change the outcome. The analyzer still reports
  that deadline use at info level, because the window choice is a human
  judgement a scanner cannot make.

## What the secure versions do not guarantee

The secure contracts fix the five patterns above and nothing more. They
have no pause mechanism, no access-control beyond a single owner, no
upgrade path, no formal verification, and no audit. A real deployment
would need all of those decisions made deliberately, plus monitoring and
an incident plan. Treat "the analyzer is quiet" as the start of review,
never the end of it.
