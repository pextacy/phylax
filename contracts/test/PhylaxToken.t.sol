// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PhylaxToken} from "../src/PhylaxToken.sol";

contract PhylaxTokenTest is Test {
    PhylaxToken t;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function setUp() public {
        t = new PhylaxToken();
        t.mint(alice, 1_000_000e6);
    }

    function test_metadata() public view {
        assertEq(t.name(), "Phylax Test USD");
        assertEq(t.symbol(), "pUSD");
        assertEq(t.decimals(), 6);
        assertEq(t.owner(), address(this));
        assertEq(t.totalSupply(), 1_000_000e6);
    }

    function test_transfer() public {
        vm.expectEmit(true, true, false, true);
        emit Transfer(alice, bob, 100e6);
        vm.prank(alice);
        assertTrue(t.transfer(bob, 100e6));
        assertEq(t.balanceOf(bob), 100e6);
        assertEq(t.balanceOf(alice), 1_000_000e6 - 100e6);
    }

    function test_transfer_insufficientBalance() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PhylaxToken.InsufficientBalance.selector, bob, 0, 1));
        t.transfer(alice, 1);
    }

    function test_transfer_toZeroReverts() public {
        vm.prank(alice);
        vm.expectRevert(PhylaxToken.ZeroAddress.selector);
        t.transfer(address(0), 1);
    }

    function test_approveAndTransferFrom() public {
        vm.expectEmit(true, true, false, true);
        emit Approval(alice, bob, 50e6);
        vm.prank(alice);
        t.approve(bob, 50e6);
        vm.prank(bob);
        t.transferFrom(alice, carol, 30e6);
        assertEq(t.allowance(alice, bob), 20e6);
        assertEq(t.balanceOf(carol), 30e6);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PhylaxToken.InsufficientAllowance.selector, bob, 20e6, 21e6));
        t.transferFrom(alice, carol, 21e6);
    }

    function test_infiniteAllowanceNotDecremented() public {
        vm.prank(alice);
        t.approve(bob, type(uint256).max);
        vm.prank(bob);
        t.transferFrom(alice, carol, 500e6);
        assertEq(t.allowance(alice, bob), type(uint256).max);
    }

    function test_faucetMint_capped() public {
        vm.prank(bob);
        t.faucetMint(bob, 1_000e6);
        assertEq(t.balanceOf(bob), 1_000e6);
        uint256 over = 1_000e6 + 1;
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PhylaxToken.OverFaucetCap.selector, over, 1_000e6));
        t.faucetMint(bob, over);
    }

    function test_mint_onlyOwner() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PhylaxToken.NotOwner.selector, bob));
        t.mint(bob, 1);
    }

    function testFuzz_transfersConserveSupply(uint256 a1, uint256 a2, uint256 a3) public {
        uint256 supply = t.totalSupply();
        a1 = bound(a1, 0, t.balanceOf(alice));
        vm.prank(alice);
        t.transfer(bob, a1);
        a2 = bound(a2, 0, t.balanceOf(bob));
        vm.prank(bob);
        t.transfer(carol, a2);
        a3 = bound(a3, 0, t.balanceOf(carol));
        vm.prank(carol);
        t.approve(alice, a3);
        vm.prank(alice);
        t.transferFrom(carol, alice, a3);
        assertEq(t.totalSupply(), supply);
        assertEq(t.balanceOf(alice) + t.balanceOf(bob) + t.balanceOf(carol), supply);
    }
}
