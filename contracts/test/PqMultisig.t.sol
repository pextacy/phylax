// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqKeys} from "../src/PqGuard.sol";
import {PqTest} from "./MockPqc.sol";
import {PqMultisig} from "../src/PqMultisig.sol";

contract Reverter {
    error Nope(uint256 code);

    function boom() external pure {
        revert Nope(42);
    }
}

contract PqMultisigTest is PqTest {
    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes data, address[] signers);
    event Deposited(address indexed from, uint256 amount);

    PqMultisig m;
    address[] g; // guardians, strictly ascending
    address payable alice = payable(makeAddr("alice"));
    address mallory = makeAddr("mallory");
    address newbie = makeAddr("newbie");

    function setUp() public {
        _installPqc();
        address[3] memory raw = [makeAddr("g1"), makeAddr("g2"), makeAddr("g3")];
        for (uint256 i; i < 3; ++i) {
            _register(raw[i]);
            g.push(raw[i]);
        }
        _sortG();
        _register(mallory);
        vm.deal(address(this), 100 ether);
        m = new PqMultisig{value: 10 ether}(g, 2);
    }

    // --------------------------------------------------------------- helpers

    function _sortG() internal {
        for (uint256 i; i < g.length; ++i) {
            for (uint256 j = i + 1; j < g.length; ++j) {
                if (g[j] < g[i]) (g[i], g[j]) = (g[j], g[i]);
            }
        }
    }

    function _two(address a, address b) internal pure returns (address[] memory s) {
        s = new address[](2);
        (s[0], s[1]) = a < b ? (a, b) : (b, a);
    }

    function _one(address a) internal pure returns (address[] memory s) {
        s = new address[](1);
        s[0] = a;
    }

    function _sigs(address[] memory signers, address to, uint256 value, bytes memory data, uint256 d)
        internal
        view
        returns (bytes[] memory out)
    {
        bytes memory msg_ = m.txMessage(to, value, data, d);
        out = new bytes[](signers.length);
        for (uint256 i; i < signers.length; ++i) {
            out[i] = _sig(signers[i], msg_);
        }
    }

    function _exec(address to, uint256 value, bytes memory data, address[] memory signers) internal {
        uint256 d = block.timestamp + 600;
        bytes[] memory s = _sigs(signers, to, value, data, d);
        m.execute(to, value, data, d, signers, s);
    }

    // ------------------------------------------------------------ happy path

    function test_2of3_pays() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[2]);
        bytes[] memory s = _sigs(signers, alice, 3 ether, "", d);
        vm.expectEmit(address(m));
        emit Executed(0, alice, 3 ether, "", signers);
        vm.prank(makeAddr("relayer")); // anyone may submit
        m.execute(alice, 3 ether, "", d, signers, s);
        assertEq(alice.balance, 3 ether);
        assertEq(m.nonce(), 1);
    }

    function test_3of3_pays() public {
        _exec(alice, 1 ether, "", g);
        assertEq(alice.balance, 1 ether);
    }

    function test_receive_emitsDeposited() public {
        vm.expectEmit(address(m));
        emit Deposited(address(this), 1 ether);
        (bool ok,) = address(m).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(m).balance, 11 ether);
    }

    function test_txMessage_encoding() public view {
        uint256 d = 1234;
        bytes memory expected = abi.encodePacked(
            "PHYLAX-MSIG-v1", block.chainid, address(m), uint256(0), d, keccak256(abi.encode(alice, 5, hex"beef"))
        );
        assertEq(m.txMessage(alice, 5, hex"beef", d), expected);
        assertEq(expected.length, 14 + 32 + 20 + 32 + 32 + 32);
    }

    // --------------------------------------------------------------- refusals

    function test_1of3_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _one(g[0]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.BelowThreshold.selector, 1, 2));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_nonGuardianSigner_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], mallory); // mallory has a valid PQ key, but is no guardian
        bytes[] memory s = _sigs(signers, mallory, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.NotGuardian.selector, mallory));
        m.execute(mallory, 1 ether, "", d, signers, s);
    }

    function test_duplicateSigners_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = new address[](2);
        signers[0] = g[0];
        signers[1] = g[0];
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.SignersNotSorted.selector, g[0]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_unsortedSigners_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = new address[](2);
        signers[0] = g[1];
        signers[1] = g[0];
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.SignersNotSorted.selector, g[0]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_lengthMismatch_refused() public {
        uint256 d = block.timestamp + 600;
        bytes[] memory s = _sigs(_two(g[0], g[1]), alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.LengthMismatch.selector, 3, 2));
        m.execute(alice, 1 ether, "", d, g, s);
    }

    function test_tamperedSignature_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        s[1][3] = bytes1(uint8(s[1][3]) ^ 0x01);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.BadSignature.selector, g[1]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_signatureBoundToToValueDataDeadline() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        bytes memory bad = abi.encodeWithSelector(PqMultisig.BadSignature.selector, g[0]);

        vm.expectRevert(bad);
        m.execute(mallory, 1 ether, "", d, signers, s); // other recipient
        vm.expectRevert(bad);
        m.execute(alice, 2 ether, "", d, signers, s); // other amount
        vm.expectRevert(bad);
        m.execute(alice, 1 ether, hex"01", d, signers, s); // other data
        vm.expectRevert(bad);
        m.execute(alice, 1 ether, "", d + 1, signers, s); // other deadline

        m.execute(alice, 1 ether, "", d, signers, s); // the real one still works
        assertEq(alice.balance, 1 ether);
    }

    function test_signatureBoundToChain() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.BadSignature.selector, g[0]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_replayAfterNonceBump_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        m.execute(alice, 1 ether, "", d, signers, s);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.BadSignature.selector, g[0]));
        m.execute(alice, 1 ether, "", d, signers, s);
        assertEq(alice.balance, 1 ether);
    }

    function test_expired_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.Expired.selector, d));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_guardianKeyUnregisteredAtExecution_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        keys.setState(g[1], 0);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, g[1]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_guardianKeyUnprovenAtExecution_refused() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        keys.setState(g[0], 1);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, g[0]));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_failingCall_bubblesRevertAndKeepsNonce() public {
        Reverter r = new Reverter();
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes memory data = abi.encodeCall(Reverter.boom, ());
        bytes[] memory s = _sigs(signers, address(r), 0, data, d);
        vm.expectRevert(abi.encodeWithSelector(Reverter.Nope.selector, 42));
        m.execute(address(r), 0, data, d, signers, s);
        assertEq(m.nonce(), 0);

        // empty returndata (ETH to a non-payable contract) -> CallFailed
        bytes[] memory s2 = _sigs(signers, address(r), 1 ether, "", d);
        vm.expectRevert(PqMultisig.CallFailed.selector);
        m.execute(address(r), 1 ether, "", d, signers, s2);
        assertEq(m.nonce(), 0);
        assertEq(address(m).balance, 10 ether);
    }

    // -------------------------------------------------- guardian management

    function test_addGuardian_viaSelfCall() public {
        _register(newbie);
        _exec(address(m), 0, abi.encodeCall(PqMultisig.addGuardian, (newbie, 3)), _two(g[0], g[1]));
        assertTrue(m.isGuardian(newbie));
        assertEq(m.guardians().length, 4);
        assertEq(m.threshold(), 3);
        assertEq(m.nonce(), 1);

        // two approvals no longer suffice
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.BelowThreshold.selector, 2, 3));
        m.execute(alice, 1 ether, "", d, signers, s);

        // the new guardian can co-sign
        address[] memory three = new address[](3);
        three[0] = g[0];
        three[1] = g[1];
        three[2] = newbie;
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (three[j] < three[i]) (three[i], three[j]) = (three[j], three[i]);
            }
        }
        _exec(alice, 1 ether, "", three);
        assertEq(alice.balance, 1 ether);
    }

    function test_addGuardian_requiresProvenKey() public {
        keys.setState(newbie, 1); // registered, possession not proven
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes memory data = abi.encodeCall(PqMultisig.addGuardian, (newbie, 2));
        bytes[] memory s = _sigs(signers, address(m), 0, data, d);
        vm.expectRevert(abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, newbie));
        m.execute(address(m), 0, data, d, signers, s);
        assertFalse(m.isGuardian(newbie));
        assertEq(m.nonce(), 0);
    }

    function test_removeGuardian_viaSelfCall() public {
        address gone = g[2];
        _exec(address(m), 0, abi.encodeCall(PqMultisig.removeGuardian, (gone, 2)), _two(g[0], g[1]));
        assertFalse(m.isGuardian(gone));
        address[] memory left = m.guardians();
        assertEq(left.length, 2);
        assertTrue(left[0] != gone && left[1] != gone);

        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], gone);
        bytes[] memory s = _sigs(signers, alice, 1 ether, "", d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.NotGuardian.selector, gone));
        m.execute(alice, 1 ether, "", d, signers, s);
    }

    function test_removeGuardian_cannotBreakThreshold() public {
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes memory data = abi.encodeCall(PqMultisig.removeGuardian, (g[2], 3));
        bytes[] memory s = _sigs(signers, address(m), 0, data, d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.InvalidThreshold.selector, 3, 2));
        m.execute(address(m), 0, data, d, signers, s);
        assertTrue(m.isGuardian(g[2]));
    }

    function test_changeThreshold_viaSelfCall() public {
        _exec(address(m), 0, abi.encodeCall(PqMultisig.changeThreshold, (1)), _two(g[0], g[1]));
        assertEq(m.threshold(), 1);
        _exec(alice, 1 ether, "", _one(g[2]));
        assertEq(alice.balance, 1 ether);

        uint256 d = block.timestamp + 600;
        address[] memory signers = _one(g[0]);
        bytes memory data = abi.encodeCall(PqMultisig.changeThreshold, (4));
        bytes[] memory s = _sigs(signers, address(m), 0, data, d);
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.InvalidThreshold.selector, 4, 3));
        m.execute(address(m), 0, data, d, signers, s);
    }

    function test_onlySelf_directCallsRefused() public {
        _register(newbie);
        vm.startPrank(g[0]); // even a guardian, even its classical key
        vm.expectRevert(PqMultisig.OnlySelf.selector);
        m.addGuardian(newbie, 2);
        vm.expectRevert(PqMultisig.OnlySelf.selector);
        m.removeGuardian(g[1], 1);
        vm.expectRevert(PqMultisig.OnlySelf.selector);
        m.changeThreshold(1);
        vm.stopPrank();
    }

    // ----------------------------------------------------------- constructor

    function _deployExpect(address[] memory gs, uint256 t, bytes memory err) internal {
        vm.expectRevert(err);
        new PqMultisig(gs, t);
    }

    function test_constructorValidation() public {
        address[] memory gs = new address[](2);
        gs[0] = g[0];
        gs[1] = address(0);
        _deployExpect(gs, 1, abi.encodeWithSelector(PqMultisig.ZeroAddress.selector));

        gs[1] = g[0];
        _deployExpect(gs, 1, abi.encodeWithSelector(PqMultisig.DuplicateGuardian.selector, g[0]));

        gs[1] = g[1];
        _deployExpect(gs, 0, abi.encodeWithSelector(PqMultisig.InvalidThreshold.selector, 0, 2));
        _deployExpect(gs, 3, abi.encodeWithSelector(PqMultisig.InvalidThreshold.selector, 3, 2));
        _deployExpect(new address[](0), 1, abi.encodeWithSelector(PqMultisig.InvalidThreshold.selector, 1, 0));

        gs[1] = newbie; // no key
        _deployExpect(gs, 1, abi.encodeWithSelector(PqKeys.PqKeyNotRegistered.selector, newbie));
        keys.setState(newbie, 1); // key, no proof of possession
        _deployExpect(gs, 1, abi.encodeWithSelector(PqKeys.PqKeyNotProven.selector, newbie));

        address[] memory many = new address[](21);
        for (uint256 i; i < 21; ++i) {
            many[i] = address(uint160(0x1000 + i));
            _register(many[i]);
        }
        _deployExpect(many, 2, abi.encodeWithSelector(PqMultisig.TooManyGuardians.selector, 21));

        address[] memory twenty = new address[](20);
        for (uint256 i; i < 20; ++i) twenty[i] = many[i];
        PqMultisig ok = new PqMultisig(twenty, 20);
        assertEq(ok.guardians().length, 20);
    }

    // ------------------------------------------------------------------ fuzz

    function testFuzz_randomSignaturesNeverExecute(bytes memory sa, bytes memory sb, uint256 value) public {
        value = bound(value, 0, 10 ether);
        uint256 d = block.timestamp + 600;
        address[] memory signers = _two(g[0], g[1]);
        bytes[] memory valid = _sigs(signers, alice, value, "", d);
        vm.assume(keccak256(sa) != keccak256(valid[0]) || keccak256(sb) != keccak256(valid[1]));
        bytes[] memory s = new bytes[](2);
        s[0] = sa;
        s[1] = sb;
        vm.expectRevert();
        m.execute(alice, value, "", d, signers, s);
        assertEq(m.nonce(), 0);
        assertEq(alice.balance, 0);
    }

    // --- audit regressions

    // two guardian accounts that registered the same ML-DSA-87 key fill one seat, not two
    function test_sharedKey_countsOnce() public {
        SharedKeyPqc impl = new SharedKeyPqc();
        vm.etch(PQC_VERIFY, address(impl).code);
        vm.etch(PQC_KEYS, address(impl).code);
        SharedKeyPqc reg = SharedKeyPqc(PQC_KEYS);
        address a1 = makeAddr("a1");
        address a2 = makeAddr("a2");
        address a3 = makeAddr("a3");
        reg.setAlias(a1, a1);
        reg.setAlias(a2, a2);
        reg.setAlias(a3, a1); // a3 registered a1's key
        address[] memory gs = new address[](3);
        gs[0] = a1;
        gs[1] = a2;
        gs[2] = a3;
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (gs[j] < gs[i]) (gs[i], gs[j]) = (gs[j], gs[i]);
            }
        }
        PqMultisig m = new PqMultisig{value: 5 ether}(gs, 2);
        address thief = makeAddr("thief");
        uint256 d = block.timestamp + 600;
        bytes memory msg_ = m.txMessage(thief, 5 ether, "", d);
        bytes memory one = abi.encodePacked(keccak256(abi.encodePacked("ok", abi.encodePacked("pk", a1), msg_)));
        address[] memory signers = new address[](2);
        (signers[0], signers[1]) = a1 < a3 ? (a1, a3) : (a3, a1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = one;
        sigs[1] = one;
        vm.expectRevert(abi.encodeWithSelector(PqMultisig.SharedKey.selector, signers[1]));
        m.execute(thief, 5 ether, "", d, signers, sigs);
        assertEq(thief.balance, 0);
    }
}

/// pqcKeyStatus where several accounts can resolve to one key.
contract SharedKeyPqc {
    mapping(address => address) public alias_;

    function setAlias(address a, address canonical) external {
        alias_[a] = canonical;
    }

    function pqcVerify(bytes calldata pubkey, bytes calldata signature, bytes calldata message) external pure returns (bool) {
        return keccak256(signature) == keccak256(abi.encodePacked(keccak256(abi.encodePacked("ok", pubkey, message))));
    }

    function pqcKeyStatus(address account) external view returns (bool, uint8, bytes memory, bool) {
        address c = alias_[account];
        if (c == address(0)) return (false, 1, bytes(""), false);
        return (true, 1, abi.encodePacked("pk", c), true);
    }
}
