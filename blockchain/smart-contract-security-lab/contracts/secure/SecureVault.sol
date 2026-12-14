// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SecureVault — educational reference implementation
/// @notice The fixed counterpart of ../vulnerable/VulnerableVault.sol.
///         Fixes: checks-effects-interactions, a reentrancy guard, checked
///         call results, and no timestamp-based bonus.
/// @dev Still a teaching example, not audited production code. Do not
///      deploy with real funds without an independent audit.
contract SecureVault {
    mapping(address => uint256) public balances;
    mapping(address => bool) public claimedBonus;
    uint256 public bonusAmount = 0.01 ether;
    bool private _locked;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);
    event BonusClaimed(address indexed user, uint256 amount);

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    function deposit() external payable {
        require(msg.value > 0, "nothing to deposit");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraw the caller's full balance.
    /// @dev Effects (clearing the balance) happen before the interaction
    ///      (the external call), the call result is checked, and the
    ///      nonReentrant guard blocks re-entry as defence in depth. If the
    ///      call fails the whole transaction reverts, restoring the balance.
    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        balances[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "withdrawal failed");
        emit Withdrawn(msg.sender, amount);
    }

    /// @notice Claim the fixed one-time bonus. No timestamp is involved:
    ///         eligibility is simply "has not claimed yet".
    function claimBonus() external nonReentrant {
        require(!claimedBonus[msg.sender], "bonus already claimed");
        require(address(this).balance >= bonusAmount, "bonus pool empty");
        claimedBonus[msg.sender] = true;
        (bool ok, ) = payable(msg.sender).call{value: bonusAmount}("");
        require(ok, "bonus payment failed");
        emit BonusClaimed(msg.sender, bonusAmount);
    }

    /// @notice Fund the bonus pool.
    function fundBonusPool() external payable {}

    receive() external payable {}
}
