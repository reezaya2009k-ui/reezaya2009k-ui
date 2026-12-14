// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableEscrow — EDUCATIONAL ONLY, DO NOT DEPLOY
/// @notice A deliberately vulnerable escrow used to teach classic Solidity
///         anti-patterns. Every flaw is labelled with the analyzer rule
///         that detects it. Never use this code with real funds.
/// @dev Flaws: [SCS002] tx.origin authorization, [SCS004] unchecked send,
///      [SCS001] call before state update, [SCS005] exact timestamp check.
///      See ../secure/SecureEscrow.sol.
contract VulnerableEscrow {
    enum State {
        AwaitingPayment,
        Funded,
        Released,
        Refunded
    }

    address public buyer;
    address public seller;
    uint256 public amount;
    uint256 public deadline;
    State public state;

    event Funded(address indexed buyer, uint256 amount);
    event Released(address indexed seller, uint256 amount);
    event Refunded(address indexed buyer, uint256 amount);

    constructor(address seller_, uint256 deadline_) {
        buyer = msg.sender;
        seller = seller_;
        deadline = deadline_;
        state = State.AwaitingPayment;
    }

    function fund() external payable {
        require(msg.sender == buyer, "only buyer funds");
        require(state == State.AwaitingPayment, "already funded");
        require(msg.value > 0, "nothing to fund");
        amount = msg.value;
        state = State.Funded;
        emit Funded(msg.sender, msg.value);
    }

    /// @notice Release the escrowed funds to the seller.
    /// @dev [SCS002] tx.origin authorizes the transaction starter, not the
    ///      immediate caller: a malicious contract can trick the buyer into
    ///      calling it and this check still passes.
    ///      [SCS004] send() failure is ignored. [SCS001] state is updated
    ///      only after the external call.
    function release() external {
        require(tx.origin == buyer, "only buyer releases");
        require(state == State.Funded, "not funded");
        payable(seller).send(amount);
        state = State.Released;
        emit Released(seller, amount);
    }

    /// @notice Refund the buyer.
    /// @dev [SCS005] Exact equality with block.timestamp is fragile and
    ///      producer-influenced; the refund may become practically
    ///      unreachable. [SCS004]/[SCS001] repeat the unchecked call and
    ///      call-before-state-update flaws.
    function refund() external {
        require(state == State.Funded, "not funded");
        require(block.timestamp == deadline, "not exactly at deadline");
        payable(buyer).call{value: amount}("");
        state = State.Refunded;
        emit Refunded(buyer, amount);
    }
}
