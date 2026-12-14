// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableVault — EDUCATIONAL ONLY, DO NOT DEPLOY
/// @notice A deliberately vulnerable ether vault used to teach classic
///         Solidity anti-patterns. Every flaw is labelled with the analyzer
///         rule that detects it. Never use this code with real funds.
/// @dev Flaws: [SCS001] reentrancy, [SCS004] unchecked call,
///      [SCS005] timestamp dependence. See ../secure/SecureVault.sol.
contract VulnerableVault {
    mapping(address => uint256) public balances;
    mapping(address => bool) public claimedBonus;
    uint256 public bonusAmount = 0.01 ether;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);

    function deposit() external payable {
        require(msg.value > 0, "nothing to deposit");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraw the caller's full balance.
    /// @dev [SCS001] The external call happens BEFORE the balance is
    ///      cleared, so a malicious receiver contract can re-enter
    ///      withdraw() from its fallback and drain the vault.
    ///      [SCS004] The call's success flag is ignored, so a failed
    ///      payment would still be treated as completed below.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        payable(msg.sender).call{value: amount}("");
        balances[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);
    }

    /// @notice Claim a small "lucky second" bonus.
    /// @dev [SCS005] The outcome depends on block.timestamp parity, which
    ///      a block producer can influence. [SCS001]/[SCS004] repeat the
    ///      call-before-state-update and unchecked-call flaws.
    function claimBonus() external {
        require(!claimedBonus[msg.sender], "bonus already claimed");
        require(address(this).balance >= bonusAmount, "bonus pool empty");
        if (block.timestamp % 2 == 0) {
            payable(msg.sender).call{value: bonusAmount}("");
            claimedBonus[msg.sender] = true;
        }
    }

    /// @notice Fund the bonus pool.
    function fundBonusPool() external payable {}

    receive() external payable {}
}
