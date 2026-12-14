// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SecureEscrow — educational reference implementation
/// @notice The fixed counterpart of ../vulnerable/VulnerableEscrow.sol.
///         Fixes: msg.sender authorization (never tx.origin), state updated
///         before payment, checked call results, a reentrancy guard, and a
///         deadline expressed as "at or after" instead of exact equality.
/// @dev Still a teaching example, not audited production code. Do not
///      deploy with real funds without an independent audit.
contract SecureEscrow {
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
    bool private _locked;

    event Funded(address indexed buyer, uint256 amount);
    event Released(address indexed seller, uint256 amount);
    event Refunded(address indexed buyer, uint256 amount);

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    /// @param seller_ Recipient of the escrowed funds.
    /// @param deadline_ Unix time after which the buyer may refund. Choose
    ///        a window measured in hours or days, not seconds, so normal
    ///        block-producer timestamp drift cannot change the outcome.
    constructor(address seller_, uint256 deadline_) {
        require(seller_ != address(0), "seller is zero address");
        require(deadline_ > 0, "deadline required");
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
    /// @dev Authorized by msg.sender, state moves to Released before the
    ///      payment call, and the call result is checked. A failed payment
    ///      reverts everything, leaving the escrow Funded and retryable.
    function release() external nonReentrant {
        require(msg.sender == buyer, "only buyer releases");
        require(state == State.Funded, "not funded");
        state = State.Released;
        (bool ok, ) = payable(seller).call{value: amount}("");
        require(ok, "release payment failed");
        emit Released(seller, amount);
    }

    /// @notice Refund the buyer once the deadline has passed.
    /// @dev "At or after the deadline" (>=) with a generous window is the
    ///      accepted way to use block.timestamp; exact equality is not.
    function refund() external nonReentrant {
        require(msg.sender == buyer, "only buyer refunds");
        require(state == State.Funded, "not funded");
        require(block.timestamp >= deadline, "deadline not reached");
        state = State.Refunded;
        (bool ok, ) = payable(buyer).call{value: amount}("");
        require(ok, "refund payment failed");
        emit Refunded(buyer, amount);
    }
}
