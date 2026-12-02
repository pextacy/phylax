// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqTest} from "./MockPqc.sol";
import {PqNotary} from "../src/PqNotary.sol";
import {PqGuard} from "../src/PqGuard.sol";

contract PqNotaryTest is PqTest {
    PqNotary n;
    address notary = makeAddr("notary");
    address client = makeAddr("client");
    address mallory = makeAddr("mallory");
    bytes32 constant DOC = keccak256("contract draft v3");
    bytes32 schema;

    function setUp() public {
        _installPqc();
        _register(notary);
        _register(client);
        _register(mallory);
        n = new PqNotary();
        vm.prank(notary);
        schema = n.registerSchema("contract-draft-v1");
    }

    function _attest(uint64 exp) internal returns (bytes32) {
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(notary, n.pqMessage(notary, n.ATTEST(), abi.encode(DOC, schema, exp), d));
        return n.attest(notary, DOC, schema, exp, d, sig);
    }

    // 39. schema registry
    function test_schema() public {
        (address creator, string memory name) = n.schemas(schema);
        assertEq(creator, notary);
        assertEq(name, "contract-draft-v1");
        vm.prank(notary);
        vm.expectRevert(abi.encodeWithSelector(PqNotary.SchemaExists.selector, schema));
        n.registerSchema("contract-draft-v1");
        vm.expectRevert(PqNotary.EmptyName.selector);
        n.registerSchema("");
        // same name, different creator = different schema
        vm.prank(client);
        assertTrue(n.registerSchema("contract-draft-v1") != schema);
    }

    // 34. attest with PQ
    function test_attest() public {
        bytes32 uid = _attest(0);
        PqNotary.Attestation memory a = n.getAttestation(uid);
        assertEq(a.attester, notary);
        assertEq(a.docHash, DOC);
        assertEq(uint256(n.statusOf(uid)), uint256(PqNotary.Status.Valid));
        assertTrue(n.isAttested(DOC, notary, schema));
        assertFalse(n.isAttested(DOC, client, schema));
    }

    function test_attest_validation() public {
        vm.expectRevert(PqNotary.ZeroDocHash.selector);
        n.attest(notary, 0, schema, 0, block.timestamp + 1, "");
        vm.expectRevert(abi.encodeWithSelector(PqNotary.UnknownSchema.selector, bytes32("nope")));
        n.attest(notary, DOC, "nope", 0, block.timestamp + 1, "");
        vm.expectRevert(abi.encodeWithSelector(PqNotary.BadExpiry.selector, uint64(block.timestamp)));
        n.attest(notary, DOC, schema, uint64(block.timestamp), block.timestamp + 1, "");
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, n.pqMessage(notary, n.ATTEST(), abi.encode(DOC, schema, uint64(0)), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        n.attest(notary, DOC, schema, 0, d, forged);
    }

    // 35. revoke with the attester's PQ key
    function test_revoke() public {
        bytes32 uid = _attest(0);
        uint256 d = block.timestamp + 600;
        bytes memory forged = _sig(mallory, n.pqMessage(notary, n.REVOKE(), abi.encode(uid), d));
        vm.expectRevert(PqGuard.BadPqSignature.selector);
        n.revoke(uid, d, forged);
        bytes memory sig = _sig(notary, n.pqMessage(notary, n.REVOKE(), abi.encode(uid), d));
        n.revoke(uid, d, sig);
        assertEq(uint256(n.statusOf(uid)), uint256(PqNotary.Status.Revoked));
        assertFalse(n.isAttested(DOC, notary, schema));
        vm.expectRevert(abi.encodeWithSelector(PqNotary.NotValid.selector, uid, PqNotary.Status.Revoked));
        n.revoke(uid, d, sig);
    }

    // 36. verification: expiry and unknown
    function test_expiry() public {
        bytes32 uid = _attest(uint64(block.timestamp + 1 days));
        assertEq(uint256(n.statusOf(uid)), uint256(PqNotary.Status.Valid));
        vm.warp(block.timestamp + 1 days);
        assertEq(uint256(n.statusOf(uid)), uint256(PqNotary.Status.Expired));
        assertFalse(n.isAttested(DOC, notary, schema));
        assertEq(uint256(n.statusOf(bytes32("x"))), uint256(PqNotary.Status.Unknown));
        vm.expectRevert(abi.encodeWithSelector(PqNotary.UnknownAttestation.selector, bytes32("x")));
        n.getAttestation(bytes32("x"));
    }

    // 37. co-signatures
    function test_cosign() public {
        bytes32 uid = _attest(0);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(client, n.pqMessage(client, n.COSIGN(), abi.encode(uid), d));
        n.cosign(uid, client, d, sig);
        assertTrue(n.hasCosigned(uid, client));
        assertEq(n.cosignersOf(uid)[0], client);
        vm.expectRevert(abi.encodeWithSelector(PqNotary.AlreadyCosigned.selector, client));
        n.cosign(uid, client, d, sig);
    }

    function test_cosign_notByAttester() public {
        bytes32 uid = _attest(0);
        uint256 d = block.timestamp + 600;
        bytes memory sig = _sig(notary, n.pqMessage(notary, n.COSIGN(), abi.encode(uid), d));
        vm.expectRevert(PqNotary.AttesterCannotCosign.selector);
        n.cosign(uid, notary, d, sig);
    }

    // there is no slot cap to squat: the intended party can always co-sign
    function test_cosign_cannotBeSquatted() public {
        bytes32 uid = _attest(0);
        uint256 d = block.timestamp + 600;
        for (uint256 i = 1; i <= 20; ++i) {
            address sybil = address(uint160(0x5000 + i));
            _register(sybil);
            n.cosign(uid, sybil, d, _sig(sybil, n.pqMessage(sybil, n.COSIGN(), abi.encode(uid), d)));
        }
        n.cosign(uid, client, d, _sig(client, n.pqMessage(client, n.COSIGN(), abi.encode(uid), d)));
        assertTrue(n.hasCosigned(uid, client));
    }

    function test_cosign_notOnExpired() public {
        bytes32 uid = _attest(uint64(block.timestamp + 10));
        vm.warp(block.timestamp + 10);
        vm.expectRevert(abi.encodeWithSelector(PqNotary.NotValid.selector, uid, PqNotary.Status.Expired));
        n.cosign(uid, client, block.timestamp + 1, "");
    }

    // 38. listings
    function test_listings() public {
        bytes32 a = _attest(0);
        bytes32 b = _attest(0);
        assertTrue(a != b);
        assertEq(n.attestationsBy(notary).length, 2);
        assertEq(n.attestationsOf(DOC).length, 2);
        assertEq(n.attestationCount(), 2);
        assertEq(n.uidFor(notary, DOC, schema, 1), b);
        assertEq(n.latestUid(DOC, notary, schema), b);
    }
}
