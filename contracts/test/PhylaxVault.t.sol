// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PhylaxVault} from "../src/PhylaxVault.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";

contract PhylaxVaultTest is PqTest {
    PhylaxVault v;
    address owner = makeAddr("owner");
    address guardian = makeAddr("guardian");
    address guardian2 = makeAddr("guardian2");
    address payable alice = payable(makeAddr("alice"));
    address payable mallory = payable(makeAddr("mallory"));

    function setUp() public {
        _installPqc();
        _register(guardian);
        _register(guardian2);
        vm.deal(address(this), 100 ether);
        v = new PhylaxVault{value: 10 ether}(owner, guardian, 0.1 ether, 1 hours);
    }

    function _g(address signer, bytes32 action, bytes memory args, uint256 d) internal view returns (bytes memory) {
        return _sig(signer, v.pqMessage(signer, action, args, d));
    }

    function _wsig(address to, uint256 amt, uint256 d) internal view returns (bytes memory) {
        return _g(guardian, v.ACTION_WITHDRAW(), abi.encode(to, amt), d);
    }

    // ------------------------------------------------------------ deposits

    function test_depositsAreOpen() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        v.deposit{value: 1 ether}();
        (bool ok,) = address(v).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(v).balance, 12 ether);
    }

    // ---------------------------------------------------- classical path

    function test_classicalWithdrawUpToThreshold() public {
        vm.prank(owner);
        v.withdraw(alice, 0.1 ether);
        assertEq(alice.balance, 0.1 ether);
    }

    function test_classicalWithdrawAboveThreshold_needsPq() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.PqApprovalRequired.selector, 0.5 ether, 0.1 ether));
        v.withdraw(alice, 0.5 ether);
    }

    function test_classicalWithdraw_onlyOwner() public {
        vm.prank(mallory);
        vm.expectRevert(PhylaxVault.NotOwner.selector);
        v.withdraw(mallory, 0.01 ether);
    }

    // ----------------------------------------------------------- PQ path

    function test_pqWithdraw_anyAmount_anySubmitter() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 5 ether, d);
        vm.prank(makeAddr("relayer"));
        v.withdrawPq(alice, 5 ether, d, sig);
        assertEq(alice.balance, 5 ether);
        assertEq(v.pqNonce(guardian), 1);
    }

    function test_pqWithdraw_forgedSignature() public {
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, v.pqMessage(guardian, v.ACTION_WITHDRAW(), abi.encode(mallory, 5 ether), d));
        vm.prank(owner); // even with the owner's ECDSA key
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(mallory, 5 ether, d, forged);
    }

    function test_pqWithdraw_tamperedSignature() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 1 ether, d);
        sig[3] = bytes1(uint8(sig[3]) ^ 0x01);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, 1 ether, d, sig);
    }

    function test_pqWithdraw_boundToRecipientAndAmount() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 1 ether, d);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(mallory, 1 ether, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, 2 ether, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, 1 ether, d + 1, sig);
    }

    function test_pqWithdraw_replay() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 1 ether, d);
        v.withdrawPq(alice, 1 ether, d, sig);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, 1 ether, d, sig);
    }

    function test_pqWithdraw_expired() public {
        uint256 d = block.timestamp + 60;
        bytes memory sig = _wsig(alice, 1 ether, d);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        v.withdrawPq(alice, 1 ether, d, sig);
    }

    function test_pqWithdraw_boundToVault() public {
        PhylaxVault other = new PhylaxVault{value: 1 ether}(owner, guardian, 0.1 ether, 1 hours);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 1 ether, d); // signed for `v`
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        other.withdrawPq(alice, 1 ether, d, sig);
    }

    function test_pqWithdraw_guardianKeyNotRegistered() public {
        keys.setState(guardian, 0);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, guardian));
        v.withdrawPq(alice, 1 ether, block.timestamp + 60, hex"00");
    }

    function test_pqWithdraw_guardianKeyNotProven() public {
        keys.setState(guardian, 1);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, guardian));
        v.withdrawPq(alice, 1 ether, block.timestamp + 60, hex"00");
    }

    function test_pqWithdraw_insufficientBalance() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(alice, 50 ether, d);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.InsufficientBalance.selector, 50 ether, 10 ether));
        v.withdrawPq(alice, 50 ether, d, sig);
    }

    function test_pqWithdraw_reentrancyBlocked() public {
        Reenter r = new Reenter(v);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _wsig(address(r), 1 ether, d);
        vm.expectRevert(PhylaxVault.TransferFailed.selector);
        v.withdrawPq(payable(address(r)), 1 ether, d, sig);
        assertEq(address(v).balance, 10 ether);
    }

    // ----------------------------------------------------- guardian rotation

    function test_rotation_timelocked() public {
        uint256 d = block.timestamp + 600;
        v.proposeGuardian(guardian2, d, _g(guardian, v.ACTION_PROPOSE_GUARDIAN(), abi.encode(guardian2), d));
        assertEq(v.pendingGuardian(), guardian2);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TimelockActive.selector, uint64(block.timestamp + 1 hours)));
        v.activateGuardian();
        vm.warp(block.timestamp + 1 hours);
        vm.prank(owner);
        v.activateGuardian();
        assertEq(v.guardian(), guardian2);
        // the old guardian's approvals are now worthless
        uint256 d2 = block.timestamp + 600;
        bytes memory oldSig = _sig(guardian, v.pqMessage(guardian2, v.ACTION_WITHDRAW(), abi.encode(alice, 1 ether), d2));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, 1 ether, d2, oldSig);
        v.withdrawPq(alice, 1 ether, d2, _g(guardian2, v.ACTION_WITHDRAW(), abi.encode(alice, 1 ether), d2));
    }

    function test_rotation_needsGuardianPq() public {
        uint256 d = block.timestamp + 600;
        bytes memory bad = _sig(mallory, v.pqMessage(guardian, v.ACTION_PROPOSE_GUARDIAN(), abi.encode(mallory), d));
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.proposeGuardian(mallory, d, bad);
    }

    function test_rotation_newGuardianMustHavePqKey() public {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _g(guardian, v.ACTION_PROPOSE_GUARDIAN(), abi.encode(mallory), d);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, mallory));
        v.proposeGuardian(mallory, d, sig);
    }

    function test_rotation_cancel() public {
        uint256 d = block.timestamp + 600;
        v.proposeGuardian(guardian2, d, _g(guardian, v.ACTION_PROPOSE_GUARDIAN(), abi.encode(guardian2), d));
        v.cancelGuardian(d, _g(guardian, v.ACTION_CANCEL_GUARDIAN(), abi.encode(guardian2), d));
        assertEq(v.pendingGuardian(), address(0));
        vm.warp(block.timestamp + 2 hours);
        vm.prank(owner);
        vm.expectRevert(PhylaxVault.NoPendingGuardian.selector);
        v.activateGuardian();
    }

    /// QCAI stage 1, finding 1: a stranger cannot finalise a rotation; the owner,
    /// the current guardian and the incoming guardian can.
    function test_rotation_activateOnlyByOwnerOrGuardians() public {
        uint256 d = block.timestamp + 600;
        v.proposeGuardian(guardian2, d, _g(guardian, v.ACTION_PROPOSE_GUARDIAN(), abi.encode(guardian2), d));
        vm.warp(block.timestamp + 1 hours);
        vm.prank(mallory);
        vm.expectRevert(PhylaxVault.NotOwnerOrGuardian.selector);
        v.activateGuardian();
        assertEq(v.guardian(), guardian);

        uint256 snap = vm.snapshotState();
        vm.prank(guardian);
        v.activateGuardian();
        assertEq(v.guardian(), guardian2);
        vm.revertToState(snap);
        vm.prank(guardian2);
        v.activateGuardian();
        assertEq(v.guardian(), guardian2);
    }

    // ------------------------------------------------------------ params

    function test_setParams_needsPq() public {
        uint256 d = block.timestamp + 600;
        v.setParams(1 ether, 2 hours, d, _g(guardian, v.ACTION_SET_PARAMS(), abi.encode(1 ether, uint64(2 hours)), d));
        assertEq(v.threshold(), 1 ether);
        assertEq(v.timelock(), 2 hours);
        // an attacker cannot raise the classical threshold
        bytes memory bad = _sig(mallory, v.pqMessage(guardian, v.ACTION_SET_PARAMS(), abi.encode(100 ether, uint64(0)), d));
        vm.prank(owner);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.setParams(100 ether, 0, d, bad);
    }

    function test_setParams_timelockBounded() public {
        uint256 d = block.timestamp + 600;
        vm.expectRevert(abi.encodeWithSelector(PhylaxVault.TimelockTooLong.selector, uint64(31 days)));
        v.setParams(1 ether, 31 days, d, hex"00");
    }

    // -------------------------------------------------------------- fuzz

    function testFuzz_classicalNeverAboveThreshold(uint256 amount) public {
        amount = bound(amount, 0, 10 ether);
        vm.prank(owner);
        if (amount > 0.1 ether) {
            vm.expectRevert(abi.encodeWithSelector(PhylaxVault.PqApprovalRequired.selector, amount, 0.1 ether));
            v.withdraw(alice, amount);
        } else {
            v.withdraw(alice, amount);
            assertEq(alice.balance, amount);
        }
    }

    function testFuzz_randomSignatureNeverPays(bytes memory sig, uint256 amount) public {
        amount = bound(amount, 1, 10 ether);
        vm.assume(keccak256(sig) != keccak256(_wsig(alice, amount, block.timestamp + 600)));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        v.withdrawPq(alice, amount, block.timestamp + 600, sig);
    }
}

contract Reenter {
    PhylaxVault immutable v;

    constructor(PhylaxVault v_) {
        v = v_;
    }

    receive() external payable {
        v.withdrawPq(payable(address(this)), 1 ether, block.timestamp + 600, hex"00");
    }
}
