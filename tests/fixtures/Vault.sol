// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function balanceOf(address) external view returns (uint256);
}

/// Test fixture for the kit: a constructor with three address params that land in swapped slots plus an immutable,
/// a constructor that needs code at the token address, and batch ids that hash address(this).
contract Target {
    address public owner; // slot 0
    address public token; // slot 1
    uint256 public cap; // slot 2
    address public immutable feeTo;
    uint256 public nonce; // slot 3
    mapping(address => uint256) public credit; // slot 4
    mapping(bytes32 => uint256) public batches; // slot 5

    event BatchQueued(bytes32 indexed id, address indexed who, uint256 amount);
    event VaultFeeSkimmed(address indexed to, uint256 amount);

    error CapExceeded(uint256 amount);

    constructor(address token_, address owner_, address feeTo_, uint256 cap_) {
        require(token_.code.length > 0, "token has no code");
        owner = owner_;
        token = token_;
        feeTo = feeTo_;
        cap = cap_;
    }

    function queue(uint256 amount) external returns (bytes32 id) {
        if (amount > cap) revert CapExceeded(amount);
        id = keccak256(abi.encode(address(this), msg.sender, nonce, amount));
        nonce += 1;
        batches[id] = amount;
        credit[msg.sender] += amount;
        emit BatchQueued(id, msg.sender, amount);
    }

    function skim(uint256 amount) external {
        require(msg.sender == owner, "not owner");
        credit[feeTo] += amount;
        emit VaultFeeSkimmed(feeTo, amount);
    }

    function tokenBalance() external view returns (uint256) {
        return IERC20Like(token).balanceOf(address(this));
    }
}
