// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title FlashLoanAttackPoC
 * @dev Proof of concept for flash loan attacks
 */
contract VulnerablePriceOracle {
    mapping(address => uint256) public prices;
    
    function setPrice(address token, uint256 price) external {
        prices[token] = price;
    }
    
    function getPrice(address token) external view returns (uint256) {
        return prices[token];
    }
}

contract ManipulableLending {
    VulnerablePriceOracle public oracle;
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public borrows;
    
    constructor(address _oracle) {
        oracle = VulnerablePriceOracle(_oracle);
    }
    
    function deposit(address token, uint256 amount) external {
        deposits[msg.sender] += amount * oracle.getPrice(token);
    }
    
    function borrow(address token, uint256 amount) external {
        uint256 borrowValue = amount * oracle.getPrice(token);
        require(deposits[msg.sender] >= borrowValue * 2, "Undercollateralized");
        borrows[msg.sender] += borrowValue;
    }
    
    function getCollateralRatio(address user) external view returns (uint256) {
        if (borrows[user] == 0) return type(uint256).max;
        return (deposits[user] * 100) / borrows[user];
    }
}

/**
 * @title TimelockBypass
 * @dev Shows how timelocks can be bypassed
 */
contract WeakTimelock {
    mapping(bytes32 => uint256) public pendingActions;
    uint256 public constant DELAY = 2 days;
    address public owner;
    
    constructor() {
        owner = msg.sender;
    }
    
    function queueAction(bytes32 actionHash) external {
        require(msg.sender == owner, "Not owner");
        pendingActions[actionHash] = block.timestamp + DELAY;
    }
    
    function executeAction(bytes32 actionHash) external {
        require(pendingActions[actionHash] != 0, "Not queued");
        require(block.timestamp >= pendingActions[actionHash], "Too early");
        delete pendingActions[actionHash];
    }
    
    function isReady(bytes32 actionHash) external view returns (bool) {
        return pendingActions[actionHash] != 0 && block.timestamp >= pendingActions[actionHash];
    }
}

/**
 * @title SignatureReplay
 * @dev Demonstrates signature replay vulnerability
 */
contract VulnerableSignature {
    mapping(address => uint256) public nonces;
    
    function executeWithSignature(
        address to,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 hash = keccak256(abi.encodePacked(to, amount));
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "Invalid signature");
    }
}

contract SecureSignature {
    mapping(address => uint256) public nonces;
    
    function executeWithSignature(
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= deadline, "Expired");
        require(nonces[to] == nonce, "Invalid nonce");
        
        bytes32 hash = keccak256(abi.encodePacked(
            address(this), to, amount, nonce, deadline
        ));
        address signer = ecrecover(hash, v, r, s);
        require(signer == to, "Invalid signature");
        
        nonces[to]++;
    }
}
