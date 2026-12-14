# Smart Contract Security Scan

> ⚠️ Educational heuristic scan only. Findings are prompts for manual review, not proof of a vulnerability, and a clean scan is not proof of safety. Never deploy the vulnerable example contracts.

- **Files scanned:** 3
- **Total findings:** 16
- **Generated:** 2026-12-14T15:17:55+00:00

## Summary by severity

| Severity | Count |
| --- | ---: |
| critical | 0 |
| high | 8 |
| medium | 8 |
| low | 0 |
| info | 0 |

## Findings

### SCS002 · Authorization with tx.origin

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:52:17`
- **Code:** `require(tx.origin == buyer, "only buyer releases");`
- **Why it matters:** tx.origin used; it identifies the transaction starter, not the immediate caller, and must not authorize actions.
- **Recommendation:** Authorize with msg.sender, never with tx.origin.

### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:54:24`
- **Code:** `payable(seller).send(amount);`
- **Why it matters:** In release(), an external call happens before state variable 'state' is updated and no reentrancy guard was found; the receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state before the external call, and add a reentrancy guard (mutex) on functions that move value.

### SCS004 · Unchecked low-level call return value

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:54:24`
- **Code:** `payable(seller).send(amount);`
- **Why it matters:** Return value of .send is not checked; failure would be silently ignored.
- **Recommendation:** Capture the success flag and require it: (bool ok, ) = target.call{value: amount}(""); require(ok, "...");

### SCS005 · Timestamp dependence

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:66:17`
- **Code:** `require(block.timestamp == deadline, "not exactly at deadline");`
- **Why it matters:** block.timestamp feeds randomness, modulo, or an exact comparison; a block producer can bias the result.
- **Recommendation:** Never derive randomness from block.timestamp. For deadlines, use generous windows and >= / <= comparisons instead of exact equality; consider block numbers or a verifiable randomness source where fairness matters.

### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:67:23`
- **Code:** `payable(buyer).call{value: amount}("");`
- **Why it matters:** In refund(), an external call happens before state variable 'state' is updated and no reentrancy guard was found; the receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state before the external call, and add a reentrancy guard (mutex) on functions that move value.

### SCS004 · Unchecked low-level call return value

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableEscrow.sol:67:23`
- **Code:** `payable(buyer).call{value: amount}("");`
- **Why it matters:** Return value of .call is not checked; failure would be silently ignored.
- **Recommendation:** Capture the success flag and require it: (bool ok, ) = target.call{value: amount}(""); require(ok, "...");

### SCS002 · Authorization with tx.origin

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableToken.sol:44:17`
- **Code:** `require(tx.origin == owner, "only owner mints");`
- **Why it matters:** tx.origin used; it identifies the transaction starter, not the immediate caller, and must not authorize actions.
- **Recommendation:** Authorize with msg.sender, never with tx.origin.

### SCS003 · Use of delegatecall

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableToken.sol:57:14`
- **Code:** `logic.delegatecall(data);`
- **Why it matters:** delegatecall executes foreign code against this contract's storage; a hostile or upgraded target can take it over.
- **Recommendation:** Avoid delegatecall unless the target is immutable and fully trusted, the storage layout is carefully managed, and the call is restricted to a trusted role. Prefer plain calls or libraries with a fixed, audited implementation.

### SCS005 · Timestamp dependence

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableToken.sol:68:40`
- **Code:** `keccak256(abi.encodePacked(block.timestamp, msg.sender))`
- **Why it matters:** block.timestamp feeds randomness, modulo, or an exact comparison; a block producer can bias the result.
- **Recommendation:** Never derive randomness from block.timestamp. For deadlines, use generous windows and >= / <= comparisons instead of exact equality; consider block numbers or a verifiable randomness source where fairness matters.

### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableToken.sol:71:28`
- **Code:** `payable(msg.sender).call{value: reward}("");`
- **Why it matters:** In claimReward(), an external call happens before state variable 'claimedReward' is updated and no reentrancy guard was found; the receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state before the external call, and add a reentrancy guard (mutex) on functions that move value.

### SCS004 · Unchecked low-level call return value

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableToken.sol:71:28`
- **Code:** `payable(msg.sender).call{value: reward}("");`
- **Why it matters:** Return value of .call is not checked; failure would be silently ignored.
- **Recommendation:** Capture the success flag and require it: (bool ok, ) = target.call{value: amount}(""); require(ok, "...");

### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableVault.sol:33:28`
- **Code:** `payable(msg.sender).call{value: amount}("");`
- **Why it matters:** In withdraw(), an external call happens before state variable 'balances' is updated and no reentrancy guard was found; the receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state before the external call, and add a reentrancy guard (mutex) on functions that move value.

### SCS004 · Unchecked low-level call return value

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableVault.sol:33:28`
- **Code:** `payable(msg.sender).call{value: amount}("");`
- **Why it matters:** Return value of .call is not checked; failure would be silently ignored.
- **Recommendation:** Capture the success flag and require it: (bool ok, ) = target.call{value: amount}(""); require(ok, "...");

### SCS005 · Timestamp dependence

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableVault.sol:45:13`
- **Code:** `if (block.timestamp % 2 == 0) {`
- **Why it matters:** block.timestamp feeds randomness, modulo, or an exact comparison; a block producer can bias the result.
- **Recommendation:** Never derive randomness from block.timestamp. For deadlines, use generous windows and >= / <= comparisons instead of exact equality; consider block numbers or a verifiable randomness source where fairness matters.

### SCS001 · Reentrancy risk: external call before state update

- **Severity:** high
- **Location:** `contracts/vulnerable/VulnerableVault.sol:46:32`
- **Code:** `payable(msg.sender).call{value: bonusAmount}("");`
- **Why it matters:** In claimBonus(), an external call happens before state variable 'claimedBonus' is updated and no reentrancy guard was found; the receiver can re-enter with stale state.
- **Recommendation:** Follow checks-effects-interactions: update all state before the external call, and add a reentrancy guard (mutex) on functions that move value.

### SCS004 · Unchecked low-level call return value

- **Severity:** medium
- **Location:** `contracts/vulnerable/VulnerableVault.sol:46:32`
- **Code:** `payable(msg.sender).call{value: bonusAmount}("");`
- **Why it matters:** Return value of .call is not checked; failure would be silently ignored.
- **Recommendation:** Capture the success flag and require it: (bool ok, ) = target.call{value: amount}(""); require(ok, "...");
