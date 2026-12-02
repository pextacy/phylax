// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title PqNotary
/// @notice Post-quantum notarisation of documents. An attester states, with an
/// ML-DSA-87 signature verified by pqcVerify, that a document hash (e.g. the
/// plaintext hash of a file sent through Phylax Seal) meets a schema
/// ("contract-draft-v1", "invoice-approved", …). Attestations can expire, be
/// revoked by their attester, and collect PQ co-signatures from other parties
/// (anyone with a registered key may co-sign; readers check the parties they
/// care about with hasCosigned, in constant gas).
/// The document itself never touches the chain: only its hash.
contract PqNotary is PqGuard {
    bytes32 public constant ATTEST = keccak256("notary.attest");
    bytes32 public constant REVOKE = keccak256("notary.revoke");
    bytes32 public constant COSIGN = keccak256("notary.cosign");

    enum Status {
        Unknown,
        Valid,
        Revoked,
        Expired
    }

    struct Schema {
        address creator;
        string name;
    }

    struct Attestation {
        address attester;
        bytes32 docHash;
        bytes32 schema;
        uint64 createdAt;
        uint64 expiresAt; // 0 = never
        bool revoked;
    }

    mapping(bytes32 => Schema) public schemas;
    mapping(bytes32 => Attestation) internal _att;
    mapping(bytes32 => address[]) internal _cosigners;
    mapping(bytes32 => mapping(address => bool)) public hasCosigned;
    mapping(address => bytes32[]) internal _byAttester;
    mapping(bytes32 => bytes32[]) internal _byDoc;
    /// docHash → attester → schema → most recent uid (O(1) verification)
    mapping(bytes32 => mapping(address => mapping(bytes32 => bytes32))) public latestUid;
    uint256 public attestationCount;

    event SchemaRegistered(bytes32 indexed schema, address indexed creator, string name);
    event Attested(bytes32 indexed uid, address indexed attester, bytes32 indexed docHash, bytes32 schema, uint64 expiresAt);
    event AttestationRevoked(bytes32 indexed uid, address indexed attester);
    event Cosigned(bytes32 indexed uid, address indexed cosigner);

    error EmptyName();
    error SchemaExists(bytes32 schema);
    error UnknownSchema(bytes32 schema);
    error UnknownAttestation(bytes32 uid);
    error ZeroDocHash();
    error BadExpiry(uint64 expiresAt);
    error NotValid(bytes32 uid, Status status);
    error AlreadyCosigned(address cosigner);
    error AttesterCannotCosign();

    // -------------------------------------------------------------- schemas

    function schemaId(address creator, string calldata name) public pure returns (bytes32) {
        return keccak256(abi.encode(creator, name));
    }

    function registerSchema(string calldata name) external returns (bytes32 id) {
        if (bytes(name).length == 0) revert EmptyName();
        id = schemaId(msg.sender, name);
        if (schemas[id].creator != address(0)) revert SchemaExists(id);
        schemas[id] = Schema(msg.sender, name);
        emit SchemaRegistered(id, msg.sender, name);
    }

    // --------------------------------------------------------- attestations

    /// The uid of an attestation, where `n` is the global attestation counter at the time.
    function uidFor(address attester, bytes32 docHash, bytes32 schema, uint256 n) public pure returns (bytes32) {
        return keccak256(abi.encode(attester, docHash, schema, n));
    }

    function attest(
        address attester,
        bytes32 docHash,
        bytes32 schema,
        uint64 expiresAt,
        uint256 deadline,
        bytes calldata attesterSig
    ) external returns (bytes32 uid) {
        if (docHash == bytes32(0)) revert ZeroDocHash();
        if (schemas[schema].creator == address(0)) revert UnknownSchema(schema);
        if (expiresAt != 0 && expiresAt <= block.timestamp) revert BadExpiry(expiresAt);
        _requirePq(attester, ATTEST, abi.encode(docHash, schema, expiresAt), deadline, attesterSig);
        uid = uidFor(attester, docHash, schema, attestationCount++);
        _att[uid] = Attestation(attester, docHash, schema, uint64(block.timestamp), expiresAt, false);
        _byAttester[attester].push(uid);
        _byDoc[docHash].push(uid);
        latestUid[docHash][attester][schema] = uid;
        emit Attested(uid, attester, docHash, schema, expiresAt);
    }

    function revoke(bytes32 uid, uint256 deadline, bytes calldata attesterSig) external {
        Attestation storage a = _get(uid);
        Status s = statusOf(uid);
        if (s != Status.Valid) revert NotValid(uid, s);
        _requirePq(a.attester, REVOKE, abi.encode(uid), deadline, attesterSig);
        a.revoked = true;
        emit AttestationRevoked(uid, a.attester);
    }

    /// A second party adds its PQ signature to a valid attestation.
    function cosign(bytes32 uid, address cosigner, uint256 deadline, bytes calldata sig) external {
        _get(uid);
        Status s = statusOf(uid);
        if (s != Status.Valid) revert NotValid(uid, s);
        if (cosigner == _att[uid].attester) revert AttesterCannotCosign();
        if (hasCosigned[uid][cosigner]) revert AlreadyCosigned(cosigner);
        _requirePq(cosigner, COSIGN, abi.encode(uid), deadline, sig);
        hasCosigned[uid][cosigner] = true;
        _cosigners[uid].push(cosigner);
        emit Cosigned(uid, cosigner);
    }

    // ---------------------------------------------------------------- views

    function getAttestation(bytes32 uid) external view returns (Attestation memory) {
        return _get(uid);
    }

    function statusOf(bytes32 uid) public view returns (Status) {
        Attestation storage a = _att[uid];
        if (a.attester == address(0)) return Status.Unknown;
        if (a.revoked) return Status.Revoked;
        if (a.expiresAt != 0 && block.timestamp >= a.expiresAt) return Status.Expired;
        return Status.Valid;
    }

    /// True when the most recent attestation by `attester` of `docHash` under `schema`
    /// is currently valid. Constant gas: a newer attestation supersedes older ones.
    function isAttested(bytes32 docHash, address attester, bytes32 schema) external view returns (bool) {
        return statusOf(latestUid[docHash][attester][schema]) == Status.Valid;
    }

    function cosignersOf(bytes32 uid) external view returns (address[] memory) {
        return _cosigners[uid];
    }

    function attestationsBy(address attester) external view returns (bytes32[] memory) {
        return _byAttester[attester];
    }

    function attestationsOf(bytes32 docHash) external view returns (bytes32[] memory) {
        return _byDoc[docHash];
    }

    function _get(bytes32 uid) internal view returns (Attestation storage a) {
        a = _att[uid];
        if (a.attester == address(0)) revert UnknownAttestation(uid);
    }
}
