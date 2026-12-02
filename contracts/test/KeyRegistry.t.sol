// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {KeyRegistry} from "../src/KeyRegistry.sol";
import {PqGuard, PqKeys} from "../src/PqGuard.sol";

contract KeyRegistryTest is PqTest {
    KeyRegistry reg;
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");
    address relayer = makeAddr("relayer");
    address unproven = makeAddr("unproven");
    address stranger = makeAddr("stranger");

    function setUp() public {
        _installPqc();
        _register(alice);
        _register(mallory);
        keys.setState(unproven, 1);
        reg = new KeyRegistry();
    }

    function _kem(uint8 seed) internal pure returns (bytes memory k) {
        k = new bytes(1568);
        for (uint256 i; i < 1568; i += 32) {
            k[i] = bytes1(seed);
            k[i + 1] = bytes1(uint8(i));
        }
    }

    function _x(uint8 seed) internal pure returns (bytes memory x) {
        x = abi.encodePacked(keccak256(abi.encodePacked("x25519", seed)));
    }

    function _regSig(address signer, bytes memory kem, bytes memory x, uint256 d) internal view returns (bytes memory) {
        bytes memory args = abi.encode(keccak256(kem), keccak256(x));
        return _sig(signer, reg.pqMessage(signer, reg.ACTION_REGISTER(), args, d));
    }

    function _revSig(address signer, uint64 v, uint256 d) internal view returns (bytes memory) {
        return _sig(signer, reg.pqMessage(signer, reg.ACTION_REVOKE(), abi.encode(v), d));
    }

    function _d() internal view returns (uint256) {
        return block.timestamp + 600;
    }

    // ------------------------------------------------------------ register

    function test_register_valid() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory sig = _regSig(alice, kem, x, d);
        vm.expectEmit(true, true, false, true, address(reg));
        emit KeyRegistry.KeyRegistered(alice, 1, keccak256(kem), keccak256(x));
        vm.prank(alice);
        reg.register(kem, x, d, sig);

        (bytes memory k, bytes memory xx, uint64 v, uint64 at, bool active) = reg.kemOf(alice);
        assertEq(k, kem);
        assertEq(xx, x);
        assertEq(v, 1);
        assertEq(at, uint64(block.timestamp));
        assertTrue(active);
        assertTrue(reg.isActive(alice));
        assertEq(reg.kemHashOf(alice), keccak256(kem));
        assertEq(reg.versionOf(alice), 1);
        assertEq(reg.pqNonce(alice), 1);
    }

    function test_register_kemOnly_emptyX25519() public {
        bytes memory kem = _kem(2);
        uint256 d = _d();
        bytes memory sig = _regSig(alice, kem, "", d);
        vm.prank(alice);
        reg.register(kem, "", d, sig);
        (, bytes memory xx,,, bool active) = reg.kemOf(alice);
        assertEq(xx.length, 0);
        assertTrue(active);
    }

    function test_registerArgs_matchesEncoding() public view {
        bytes memory kem = _kem(3);
        bytes memory x = _x(3);
        assertEq(reg.registerArgs(kem, x), abi.encode(keccak256(kem), keccak256(x)));
    }

    function test_register_forgedSig_otherSigner() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        // mallory signs alice's message with her own key
        bytes memory args = abi.encode(keccak256(kem), keccak256(x));
        bytes memory forged = _sig(mallory, reg.pqMessage(alice, reg.ACTION_REGISTER(), args, d));
        vm.prank(alice);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.register(kem, x, d, forged);
    }

    function test_register_sigForOtherAccount_cannotBeUsedBySender() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory aliceSig = _regSig(alice, kem, x, d);
        vm.prank(mallory); // binds to msg.sender = mallory
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.register(kem, x, d, aliceSig);
    }

    function test_register_swappedKemKey_refused() public {
        uint256 d = _d();
        bytes memory sig = _regSig(alice, _kem(1), _x(1), d);
        bytes memory evil = _kem(66);
        bytes memory x = _x(1);
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.registerFor(alice, evil, x, d, sig);
    }

    function test_register_swappedX25519Key_refused() public {
        uint256 d = _d();
        bytes memory kem = _kem(1);
        bytes memory sig = _regSig(alice, kem, _x(1), d);
        bytes memory evilX = _x(66);
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.registerFor(alice, kem, evilX, d, sig);
    }

    function test_register_droppingX25519_refused() public {
        uint256 d = _d();
        bytes memory kem = _kem(1);
        bytes memory sig = _regSig(alice, kem, _x(1), d);
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.registerFor(alice, kem, "", d, sig);
    }

    function test_register_replay_refused() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory sig = _regSig(alice, kem, x, d);
        vm.prank(relayer);
        reg.registerFor(alice, kem, x, d, sig);
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.registerFor(alice, kem, x, d, sig);
        assertEq(reg.versionOf(alice), 1);
    }

    function test_register_expired() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = block.timestamp + 10;
        bytes memory sig = _regSig(alice, kem, x, d);
        vm.warp(d + 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(PqGuard.PqApprovalExpired.selector, d));
        reg.register(kem, x, d, sig);
    }

    function test_register_badKemLength() public {
        bytes memory shortKem = new bytes(1567);
        bytes memory longKem = new bytes(1569);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory s1 = _regSig(alice, shortKem, x, d);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(KeyRegistry.BadKemKeyLength.selector, 1567, 1568));
        reg.register(shortKem, x, d, s1);
        bytes memory s2 = _regSig(alice, longKem, x, d);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(KeyRegistry.BadKemKeyLength.selector, 1569, 1568));
        reg.register(longKem, x, d, s2);
    }

    function test_register_badX25519Length() public {
        bytes memory kem = _kem(1);
        bytes memory x = new bytes(31);
        uint256 d = _d();
        bytes memory sig = _regSig(alice, kem, x, d);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(KeyRegistry.BadX25519KeyLength.selector, 31));
        reg.register(kem, x, d, sig);
    }

    function test_register_unregisteredMldsaKey() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory sig = _regSig(stranger, kem, x, d);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, stranger));
        reg.register(kem, x, d, sig);
    }

    function test_register_unprovenMldsaKey() public {
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        uint256 d = _d();
        bytes memory sig = _regSig(unproven, kem, x, d);
        vm.prank(unproven);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, unproven));
        reg.register(kem, x, d, sig);
    }

    function test_registerFor_zeroAccount() public {
        bytes memory kem = _kem(1);
        uint256 d = _d();
        vm.expectRevert(KeyRegistry.ZeroAccount.selector);
        reg.registerFor(address(0), kem, "", d, "");
    }

    function test_registerFor_relayed() public {
        bytes memory kem = _kem(5);
        bytes memory x = _x(5);
        uint256 d = _d();
        bytes memory sig = _regSig(alice, kem, x, d);
        vm.prank(relayer);
        reg.registerFor(alice, kem, x, d, sig);
        assertTrue(reg.isActive(alice));
        assertFalse(reg.isActive(relayer));
        assertEq(reg.kemHashOf(alice), keccak256(kem));
    }

    // ------------------------------------------------------ rotation/revoke

    function test_rotation_andHistory() public {
        uint256 d = _d();
        bytes memory k1 = _kem(1);
        bytes memory k2 = _kem(2);
        bytes memory x2 = _x(2);
        bytes memory s1 = _regSig(alice, k1, "", d);
        vm.prank(alice);
        reg.register(k1, "", d, s1);

        vm.warp(block.timestamp + 100);
        bytes memory s2 = _regSig(alice, k2, x2, d);
        vm.prank(alice);
        reg.register(k2, x2, d, s2);

        (bytes memory k, bytes memory xx, uint64 v, uint64 at, bool active) = reg.kemOf(alice);
        assertEq(k, k2);
        assertEq(xx, x2);
        assertEq(v, 2);
        assertEq(at, uint64(block.timestamp));
        assertTrue(active);
        bytes32[] memory h = reg.historyOf(alice);
        assertEq(h.length, 2);
        assertEq(h[0], keccak256(k1));
        assertEq(h[1], keccak256(k2));
    }

    function test_revoke() public {
        uint256 d = _d();
        bytes memory kem = _kem(1);
        bytes memory x = _x(1);
        bytes memory s = _regSig(alice, kem, x, d);
        vm.prank(alice);
        reg.register(kem, x, d, s);

        bytes memory rs = _revSig(alice, 1, d);
        vm.expectEmit(true, true, false, true, address(reg));
        emit KeyRegistry.KeyRevoked(alice, 1);
        vm.prank(alice);
        reg.revoke(d, rs);

        (bytes memory k, bytes memory xx, uint64 v,, bool active) = reg.kemOf(alice);
        assertEq(k.length, 0);
        assertEq(xx.length, 0);
        assertEq(v, 1);
        assertFalse(active);
        assertFalse(reg.isActive(alice));
        assertEq(reg.kemHashOf(alice), bytes32(0));
        assertEq(reg.historyOf(alice).length, 1);

        // re-register after revoke bumps the version
        bytes memory kem2 = _kem(9);
        bytes memory s2 = _regSig(alice, kem2, "", d);
        vm.prank(alice);
        reg.register(kem2, "", d, s2);
        assertEq(reg.versionOf(alice), 2);
        assertTrue(reg.isActive(alice));
    }

    function test_revoke_noActiveKey() public {
        uint256 d = _d();
        bytes memory rs = _revSig(alice, 0, d);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(KeyRegistry.NoActiveKey.selector, alice));
        reg.revoke(d, rs);
    }

    function test_revoke_forgedAndWrongVersion() public {
        uint256 d = _d();
        bytes memory kem = _kem(1);
        bytes memory s = _regSig(alice, kem, "", d);
        vm.prank(alice);
        reg.register(kem, "", d, s);

        bytes memory forged = _sig(mallory, reg.pqMessage(alice, reg.ACTION_REVOKE(), abi.encode(uint64(1)), d));
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.revokeFor(alice, d, forged);

        bytes memory wrongV = _revSig(alice, 2, d);
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.revokeFor(alice, d, wrongV);

        bytes memory ok = _revSig(alice, 1, d);
        vm.prank(relayer);
        reg.revokeFor(alice, d, ok);
        assertFalse(reg.isActive(alice));
    }

    function test_registerSig_notUsableForRevoke() public {
        uint256 d = _d();
        bytes memory kem = _kem(1);
        bytes memory s = _regSig(alice, kem, "", d);
        vm.prank(alice);
        reg.register(kem, "", d, s);
        // a register-action signature over the same nonce can't revoke
        bytes memory crossAction = _regSig(alice, kem, "", d);
        vm.prank(alice);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.revoke(d, crossAction);
    }

    // --------------------------------------------------------------- fuzz

    function testFuzz_randomSig_neverRegisters(bytes32 seed, bytes calldata sig, bool withX) public {
        bytes memory kem = new bytes(1568);
        for (uint256 i; i < 1568; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(kem, 32), i), w)
            }
        }
        bytes memory x = withX ? abi.encodePacked(keccak256(abi.encode(seed))) : bytes("");
        uint256 d = _d();
        bytes memory valid = _regSig(alice, kem, x, d);
        vm.assume(keccak256(sig) != keccak256(valid));
        vm.prank(relayer);
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        reg.registerFor(alice, kem, x, d, sig);
        assertFalse(reg.isActive(alice));
        assertEq(reg.pqNonce(alice), 0);
    }

    function testFuzz_wrongLengths_rejected(uint16 kemLen, uint8 xLen) public {
        kemLen = uint16(bound(kemLen, 0, 4000));
        vm.assume(kemLen != 1568);
        bytes memory kem = new bytes(kemLen);
        uint256 d = _d();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(KeyRegistry.BadKemKeyLength.selector, uint256(kemLen), 1568));
        reg.register(kem, new bytes(xLen), d, "");
    }
}
