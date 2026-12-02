// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PhylaxToken
/// @notice "Phylax Test USD" (pUSD): a minimal ERC-20 test stablecoin with 6 decimals.
/// Anyone can `faucetMint` up to FAUCET_CAP per call, as often as they like, so pUSD
/// has no value and no scarcity: it exists only for testnet demos. `mint` lets the
/// deployer (`owner`) create a large amount in one call. No other admin powers exist.
contract PhylaxToken {
    string public constant name = "Phylax Test USD";
    string public constant symbol = "pUSD";
    uint8 public constant decimals = 6;
    /// Max amount one `faucetMint` call can create: 1,000 pUSD.
    uint256 public constant FAUCET_CAP = 1_000 * 10 ** 6;

    address public immutable owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error NotOwner(address caller);
    error ZeroAddress();
    error InsufficientBalance(address from, uint256 balance, uint256 needed);
    error InsufficientAllowance(address spender, uint256 allowance, uint256 needed);
    error OverFaucetCap(uint256 amount, uint256 cap);

    constructor() {
        owner = msg.sender;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        if (spender == address(0)) revert ZeroAddress();
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    /// An allowance of type(uint256).max is treated as infinite and never decremented.
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        if (a != type(uint256).max) {
            if (a < amount) revert InsufficientAllowance(msg.sender, a, amount);
            unchecked {
                allowance[from][msg.sender] = a - amount;
            }
        }
        _transfer(from, to, amount);
        return true;
    }

    /// Testnet faucet: anyone can mint up to FAUCET_CAP per call.
    function faucetMint(address to, uint256 amount) external {
        if (amount > FAUCET_CAP) revert OverFaucetCap(amount, FAUCET_CAP);
        _mint(to, amount);
    }

    function mint(address to, uint256 amount) external {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        _mint(to, amount);
    }

    function _transfer(address from, address to, uint256 amount) internal {
        if (to == address(0)) revert ZeroAddress();
        uint256 b = balanceOf[from];
        if (b < amount) revert InsufficientBalance(from, b, amount);
        unchecked {
            balanceOf[from] = b - amount;
            balanceOf[to] += amount; // cannot overflow: sum of balances == totalSupply
        }
        emit Transfer(from, to, amount);
    }

    function _mint(address to, uint256 amount) internal {
        if (to == address(0)) revert ZeroAddress();
        totalSupply += amount;
        unchecked {
            balanceOf[to] += amount;
        }
        emit Transfer(address(0), to, amount);
    }
}
