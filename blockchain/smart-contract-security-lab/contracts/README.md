# Contracts — a guided tour

> [!WARNING]
> **Educational only. Do not deploy any contract in this directory with
> real funds.** The `vulnerable/` contracts are deliberately exploitable.
> The `secure/` contracts demonstrate standard fixes but are unaudited
> teaching examples.

Each system exists twice. Read the vulnerable version, run the analyzer on
it, then diff it against the secure version:

```bash
python -m analyzer scan contracts/vulnerable/VulnerableVault.sol
diff -u contracts/vulnerable/VulnerableVault.sol contracts/secure/SecureVault.sol
python -m analyzer scan contracts/secure/SecureVault.sol
```

## Vault

- **`vulnerable/VulnerableVault.sol`** — `withdraw()` sends ether before
  clearing the balance (SCS001 reentrancy) and ignores the call result
  (SCS004). `claimBonus()` decides eligibility from `block.timestamp`
  parity (SCS005).
- **`secure/SecureVault.sol`** — balance and bonus flag are updated before
  the call, the call result is `require`d, a `nonReentrant` guard wraps
  both payouts, and the bonus is a fixed amount with no timestamp input.

## Escrow

- **`vulnerable/VulnerableEscrow.sol`** — `release()` authorizes with
  `tx.origin` (SCS002), ignores `send()` failure (SCS004), and updates
  state after paying (SCS001). `refund()` demands
  `block.timestamp == deadline` exactly (SCS005).
- **`secure/SecureEscrow.sol`** — `msg.sender` authorization, state moves
  before payment, checked calls, a reentrancy guard, and a refund window
  of "at or after the deadline" (`>=`). The analyzer reports that
  deadline check at info level on purpose: choosing a generous window is
  a human judgement.

## Token

- **`vulnerable/VulnerableToken.sol`** — `mint()` trusts `tx.origin`
  (SCS002), `executeExtension()` `delegatecall`s any caller-supplied
  address (SCS003, full storage takeover), and `claimReward()` derives a
  "random" payout from `block.timestamp` (SCS005) and pays it before
  marking the claim, unchecked (SCS001/SCS004).
- **`secure/SecureToken.sol`** — `msg.sender`-only minting, **no
  delegatecall surface at all**, a fixed reward amount, and
  checks-effects-interactions with a guard. It also implements the core
  ERC-20 surface (`transfer`, `approve`, `transferFrom`, `allowance`) in
  plain Solidity with no external dependencies.

## Comparing counts

| Directory | Findings | High | Medium | Info |
| --- | ---: | ---: | ---: | ---: |
| `vulnerable/` | 16 | 8 | 8 | 0 |
| `secure/` | 1 | 0 | 0 | 1 (escrow deadline review) |

Regenerate the committed sample reports any time with:

```bash
python -m analyzer scan contracts/vulnerable --output examples/vulnerable-report.md --fail-on never
python -m analyzer scan contracts/vulnerable --format json --output examples/vulnerable-report.json --fail-on never
python -m analyzer scan contracts/secure --output examples/secure-report.md --fail-on never
```
