// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqGuard} from "./PqGuard.sol";

/// @title KeyRegistry
/// @notice EVM-side directory of ML-KEM-1024 recipient keys (plus an optional
/// X25519 key for hybrid encryption), each bound to a QoreChain account by that
/// account's ML-DSA-87 signature, verified on chain via the `pqcVerify`
/// precompile against the key the account registered and proved in the chain's
/// own PQC key registry. A sender looks up `kemOf(recipient)` and can trust that
/// the recipient's post-quantum identity vouched for those exact encryption keys.
///
/// Signed args (inside PqGuard's domain-separated, nonce-bound message):
///   register / registerFor: abi.encode(keccak256(kemPublicKey), keccak256(x25519PublicKey))
///   revoke / revokeFor:     abi.encode(uint64 versionBeingRevoked)
contract KeyRegistry is PqGuard {
    bytes32 public constant ACTION_REGISTER = keccak256("keys.register");
    bytes32 public constant ACTION_REVOKE = keccak256("keys.revoke");

    /// FIPS 203 ML-KEM-1024 encapsulation key size.
    uint256 public constant KEM_PK_LENGTH = 1568;
    /// RFC 7748 X25519 public key size (0 = ML-KEM only).
    uint256 public constant X25519_PK_LENGTH = 32;

    struct Record {
        bytes kemPublicKey;
        bytes x25519PublicKey;
        bytes32 kemHash;
        uint64 version;
        uint64 updatedAt;
        bool active;
    }

    mapping(address => Record) internal _records;
    mapping(address => bytes32[]) internal _history;

    event KeyRegistered(address indexed account, uint64 indexed version, bytes32 kemHash, bytes32 x25519Hash);
    event KeyRevoked(address indexed account, uint64 indexed version);

    error ZeroAccount();
    error BadKemKeyLength(uint256 length, uint256 expected);
    error BadX25519KeyLength(uint256 length);
    error NoActiveKey(address account);

    // ------------------------------------------------------------ writes

    /// Bind msg.sender's encryption keys; `mldsaSig` is msg.sender's ML-DSA-87 approval.
    function register(bytes calldata kemPublicKey, bytes calldata x25519PublicKey, uint256 deadline, bytes calldata mldsaSig)
        external
    {
        _register(msg.sender, kemPublicKey, x25519PublicKey, deadline, mldsaSig);
    }

    /// Relayed registration: anyone may submit (and pay gas); the signature must be `account`'s.
    function registerFor(
        address account,
        bytes calldata kemPublicKey,
        bytes calldata x25519PublicKey,
        uint256 deadline,
        bytes calldata mldsaSig
    ) external {
        _register(account, kemPublicKey, x25519PublicKey, deadline, mldsaSig);
    }

    /// Revoke msg.sender's active keys.
    function revoke(uint256 deadline, bytes calldata mldsaSig) external {
        _revoke(msg.sender, deadline, mldsaSig);
    }

    /// Relayed revocation; the signature must be `account`'s.
    function revokeFor(address account, uint256 deadline, bytes calldata mldsaSig) external {
        _revoke(account, deadline, mldsaSig);
    }

    // ------------------------------------------------------------- views

    function kemOf(address account)
        external
        view
        returns (bytes memory kemPk, bytes memory x25519Pk, uint64 version, uint64 updatedAt, bool active)
    {
        Record storage r = _records[account];
        return (r.kemPublicKey, r.x25519PublicKey, r.version, r.updatedAt, r.active);
    }

    /// keccak256 of the active ML-KEM key, or 0 when none is active.
    function kemHashOf(address account) external view returns (bytes32) {
        Record storage r = _records[account];
        return r.active ? r.kemHash : bytes32(0);
    }

    function isActive(address account) external view returns (bool) {
        return _records[account].active;
    }

    function versionOf(address account) external view returns (uint64) {
        return _records[account].version;
    }

    /// keccak256 of every ML-KEM key the account has ever registered, oldest first.
    function historyOf(address account) external view returns (bytes32[] memory) {
        return _history[account];
    }

    /// Args the account signs to register these keys (for off-chain tooling).
    function registerArgs(bytes calldata kemPublicKey, bytes calldata x25519PublicKey)
        external
        pure
        returns (bytes memory)
    {
        return abi.encode(keccak256(kemPublicKey), keccak256(x25519PublicKey));
    }

    // ---------------------------------------------------------- internal

    function _register(
        address account,
        bytes calldata kemPk,
        bytes calldata xPk,
        uint256 deadline,
        bytes calldata sig
    ) internal {
        if (account == address(0)) revert ZeroAccount();
        if (kemPk.length != KEM_PK_LENGTH) revert BadKemKeyLength(kemPk.length, KEM_PK_LENGTH);
        if (xPk.length != 0 && xPk.length != X25519_PK_LENGTH) revert BadX25519KeyLength(xPk.length);

        bytes32 kemHash = keccak256(kemPk);
        bytes32 xHash = keccak256(xPk);
        _requirePq(account, ACTION_REGISTER, abi.encode(kemHash, xHash), deadline, sig);

        Record storage r = _records[account];
        uint64 v = r.version + 1;
        r.kemPublicKey = kemPk;
        r.x25519PublicKey = xPk;
        r.kemHash = kemHash;
        r.version = v;
        r.updatedAt = uint64(block.timestamp);
        r.active = true;
        _history[account].push(kemHash);

        emit KeyRegistered(account, v, kemHash, xHash);
    }

    function _revoke(address account, uint256 deadline, bytes calldata sig) internal {
        Record storage r = _records[account];
        if (!r.active) revert NoActiveKey(account);
        uint64 v = r.version;
        _requirePq(account, ACTION_REVOKE, abi.encode(v), deadline, sig);

        delete r.kemPublicKey;
        delete r.x25519PublicKey;
        r.kemHash = bytes32(0);
        r.updatedAt = uint64(block.timestamp);
        r.active = false;

        emit KeyRevoked(account, v);
    }
}
