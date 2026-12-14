// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableToken — EDUCATIONAL ONLY, DO NOT DEPLOY
/// @notice A deliberately vulnerable token used to teach classic Solidity
///         anti-patterns. Every flaw is labelled with the analyzer rule
///         that detects it. Never use this code with real funds.
/// @dev Flaws: [SCS002] tx.origin mint, [SCS003] delegatecall to a
///      caller-supplied target, [SCS005] timestamp "randomness",
///      [SCS001]/[SCS004] reentrant, unchecked reward payout.
///      See ../secure/SecureToken.sol.
contract VulnerableToken {
    string public name = "Vulnerable Lab Token";
    string public symbol = "VLAB";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    address public owner;

    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public claimedReward;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Mint(address indexed to, uint256 value);

    constructor(uint256 initialSupply) {
        owner = msg.sender;
        totalSupply = initialSupply;
        balanceOf[msg.sender] = initialSupply;
        emit Transfer(address(0), msg.sender, initialSupply);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(to != address(0), "zero address");
        require(balanceOf[msg.sender] >= value, "insufficient balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    /// @dev [SCS002] tx.origin lets a malicious contract mint through a
    ///      tricked owner; msg.sender is the correct check.
    function mint(address to, uint256 value) external {
        require(tx.origin == owner, "only owner mints");
        totalSupply += value;
        balanceOf[to] += value;
        emit Mint(to, value);
        emit Transfer(address(0), to, value);
    }

    /// @notice Run "extension" logic.
    /// @dev [SCS003] delegatecall to a caller-supplied target executes
    ///      foreign code against this contract's storage. An attacker can
    ///      overwrite `owner` (slot 4 in this layout's teaching example)
    ///      and take over the token completely.
    function executeExtension(address logic, bytes calldata data) external {
        logic.delegatecall(data);
    }

    /// @notice Claim a one-time ether reward of a "random" size.
    /// @dev [SCS005] block.timestamp is not randomness: it is predictable
    ///      and producer-influenced. [SCS001] the payout call happens
    ///      before claimedReward is set, so it can be re-entered.
    ///      [SCS004] the call result is ignored.
    function claimReward() external {
        require(!claimedReward[msg.sender], "reward already claimed");
        uint256 reward = (uint256(
            keccak256(abi.encodePacked(block.timestamp, msg.sender))
        ) % 100) * 0.001 ether;
        require(address(this).balance >= reward, "reward pool empty");
        payable(msg.sender).call{value: reward}("");
        claimedReward[msg.sender] = true;
    }

    /// @notice Fund the reward pool.
    function fundRewardPool() external payable {}

    receive() external payable {}
}
