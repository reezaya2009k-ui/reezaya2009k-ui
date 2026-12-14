// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SecureToken — educational reference implementation
/// @notice The fixed counterpart of ../vulnerable/VulnerableToken.sol.
///         Fixes: msg.sender authorization, no delegatecall surface at all,
///         a fixed (non-timestamp) reward, checks-effects-interactions,
///         checked call results, and a reentrancy guard. Implements the
///         core ERC-20 surface (transfer/approve/transferFrom/allowance)
///         in plain Solidity with no external dependencies.
/// @dev Still a teaching example, not audited production code. Do not
///      deploy with real funds without an independent audit.
contract SecureToken {
    string public name = "Secure Lab Token";
    string public symbol = "SLAB";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    address public owner;
    uint256 public rewardAmount = 0.01 ether;
    bool private _locked;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public claimedReward;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(
        address indexed owner,
        address indexed spender,
        uint256 value
    );
    event Mint(address indexed to, uint256 value);
    event RewardClaimed(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    constructor(uint256 initialSupply) {
        owner = msg.sender;
        totalSupply = initialSupply;
        balanceOf[msg.sender] = initialSupply;
        emit Transfer(address(0), msg.sender, initialSupply);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        require(spender != address(0), "zero address");
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(
        address from,
        address to,
        uint256 value
    ) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= value, "allowance exceeded");
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - value;
        }
        _transfer(from, to, value);
        return true;
    }

    function _transfer(address from, address to, uint256 value) internal {
        require(to != address(0), "zero address");
        require(balanceOf[from] >= value, "insufficient balance");
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }

    /// @dev Authorized by msg.sender. There is deliberately no
    ///      delegatecall or arbitrary-execution function in this contract:
    ///      the safest fix for a dangerous feature is not to ship it.
    function mint(address to, uint256 value) external onlyOwner {
        require(to != address(0), "zero address");
        totalSupply += value;
        balanceOf[to] += value;
        emit Mint(to, value);
        emit Transfer(address(0), to, value);
    }

    /// @notice Claim the fixed one-time ether reward. The amount is a
    ///         constant, not derived from block.timestamp or any other
    ///         producer-influenced value.
    function claimReward() external nonReentrant {
        require(!claimedReward[msg.sender], "reward already claimed");
        require(address(this).balance >= rewardAmount, "reward pool empty");
        claimedReward[msg.sender] = true;
        (bool ok, ) = payable(msg.sender).call{value: rewardAmount}("");
        require(ok, "reward payment failed");
        emit RewardClaimed(msg.sender, rewardAmount);
    }

    /// @notice Fund the reward pool.
    function fundRewardPool() external payable {}

    receive() external payable {}
}
