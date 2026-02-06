// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/AttackPoCs.sol";

contract PriceOracleAttackTest is Test {
    VulnerablePriceOracle oracle;
    ManipulableLending lending;
    address attacker = address(0x1);
    address token = address(0x99);

    function setUp() public {
        oracle = new VulnerablePriceOracle();
        lending = new ManipulableLending(address(oracle));
        oracle.setPrice(token, 100);
    }

    function testNormalDeposit() public {
        vm.prank(attacker);
        lending.deposit(token, 10);
        assertEq(lending.deposits(attacker), 1000);
    }

    function testPriceManipulation() public {
        vm.prank(attacker);
        lending.deposit(token, 10);
        
        oracle.setPrice(token, 1);
        
        vm.prank(attacker);
        lending.borrow(token, 400);
        
        assertEq(lending.borrows(attacker), 400);
    }
}

contract TimelockTest is Test {
    WeakTimelock timelock;

    function setUp() public {
        timelock = new WeakTimelock();
    }

    function testQueueAction() public {
        bytes32 actionHash = keccak256("test");
        timelock.queueAction(actionHash);
        assertGt(timelock.pendingActions(actionHash), 0);
    }

    function testExecuteAfterDelay() public {
        bytes32 actionHash = keccak256("test");
        timelock.queueAction(actionHash);
        
        vm.warp(block.timestamp + 2 days + 1);
        
        assertTrue(timelock.isReady(actionHash));
        timelock.executeAction(actionHash);
        assertEq(timelock.pendingActions(actionHash), 0);
    }

    function testExecuteBeforeDelayFails() public {
        bytes32 actionHash = keccak256("test");
        timelock.queueAction(actionHash);
        
        vm.expectRevert("Too early");
        timelock.executeAction(actionHash);
    }
}

contract SignatureTest is Test {
    VulnerableSignature vulnerable;
    SecureSignature secure;
    uint256 signerPk = 0x1234;
    address signer;

    function setUp() public {
        vulnerable = new VulnerableSignature();
        secure = new SecureSignature();
        signer = vm.addr(signerPk);
    }

    function testVulnerableSignature() public {
        bytes32 hash = keccak256(abi.encodePacked(address(0x1), uint256(100)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, hash);
        
        vulnerable.executeWithSignature(address(0x1), 100, v, r, s);
        vulnerable.executeWithSignature(address(0x1), 100, v, r, s);
    }

    function testSecureSignatureWithNonce() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 hash = keccak256(abi.encodePacked(
            address(secure), signer, uint256(100), uint256(0), deadline
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, hash);
        
        secure.executeWithSignature(signer, 100, 0, deadline, v, r, s);
        assertEq(secure.nonces(signer), 1);
    }
}
