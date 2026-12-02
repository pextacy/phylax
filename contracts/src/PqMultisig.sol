// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqKeys} from "./PqGuard.sol";

/// @title PqMultisig
/// @notice An M-of-N treasury wallet in which every action needs ML-DSA-87
/// approvals from M distinct guardians. A guardian is a QoreChain account whose
/// ML-DSA-87 key is registered and possession-proven in the chain's PQC key
/// registry (`pqcKeyStatus`); the key is read at verification time, so a guardian
/// whose key is revoked or unproven can no longer approve anything.
///
/// Every guardian signs the same bytes for a given action:
///   "PHYLAX-MSIG-v1" || chainId || wallet || nonce || deadline || keccak256(abi.encode(to, value, data))
/// (abi.encodePacked; the domain tag is 14 raw bytes, the numbers are uint256,
/// the wallet is a 20-byte address). The global nonce makes every approval set
/// single-use. Guardian-set management happens only through `execute` itself
/// (a call from the wallet to the wallet), so it needs M approvals too.
contract PqMultisig is PqKeys {
    bytes14 public constant MSIG_DOMAIN = "PHYLAX-MSIG-v1";
    uint256 public constant MAX_GUARDIANS = 20;

    address[] private _guardians;
    mapping(address => bool) public isGuardian;
    uint256 public threshold;
    uint256 public nonce;

    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes data, address[] signers);
    event Deposited(address indexed from, uint256 amount);
    event GuardianAdded(address indexed guardian);
    event GuardianRemoved(address indexed guardian);
    event ThresholdChanged(uint256 threshold);

    error ZeroAddress();
    error DuplicateGuardian(address guardian);
    error TooManyGuardians(uint256 count);
    error InvalidThreshold(uint256 threshold, uint256 guardianCount);
    error NotGuardian(address account);
    error SignersNotSorted(address signer);
    error LengthMismatch(uint256 signers, uint256 sigs);
    error BelowThreshold(uint256 have, uint256 need);
    error BadSignature(address signer);
    error Expired(uint256 deadline);
    error SharedKey(address signer);
    error OnlySelf();
    error CallFailed();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(address[] memory guardians_, uint256 threshold_) payable {
        uint256 n = guardians_.length;
        if (n > MAX_GUARDIANS) revert TooManyGuardians(n);
        for (uint256 i; i < n; ++i) {
            _addGuardian(guardians_[i]);
        }
        _setThreshold(threshold_);
        if (msg.value > 0) emit Deposited(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ views

    function guardians() external view returns (address[] memory) {
        return _guardians;
    }

    function guardianCount() external view returns (uint256) {
        return _guardians.length;
    }

    /// The exact bytes every guardian must sign (ML-DSA-87) to approve
    /// `to.call{value: value}(data)` at the current nonce, valid until `deadline`.
    function txMessage(address to, uint256 value, bytes memory data, uint256 deadline)
        public
        view
        returns (bytes memory)
    {
        return _message(nonce, to, value, data, deadline);
    }

    // ---------------------------------------------------------------- execute

    /// Execute `to.call{value: value}(data)` with ML-DSA-87 approvals from at least
    /// `threshold` distinct guardians. `signers` must be strictly ascending; every
    /// listed signature must be valid. Anyone may submit.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        address[] calldata signers,
        bytes[] calldata sigs
    ) external payable returns (bytes memory result) {
        if (block.timestamp > deadline) revert Expired(deadline);
        if (msg.value != 0) emit Deposited(msg.sender, msg.value);
        uint256 n = nonce;
        _checkApprovals(_message(n, to, value, data, deadline), signers, sigs);

        nonce = n + 1; // effects before the external call
        bool ok;
        (ok, result) = to.call{value: value}(data);
        if (!ok) {
            if (result.length == 0) revert CallFailed();
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }
        emit Executed(n, to, value, data, signers);
    }

    // ------------------------------------------------ guardian-set management

    function addGuardian(address guardian, uint256 newThreshold) external onlySelf {
        if (_guardians.length + 1 > MAX_GUARDIANS) revert TooManyGuardians(_guardians.length + 1);
        _addGuardian(guardian);
        _setThreshold(newThreshold);
    }

    function removeGuardian(address guardian, uint256 newThreshold) external onlySelf {
        if (!isGuardian[guardian]) revert NotGuardian(guardian);
        uint256 len = _guardians.length;
        for (uint256 i; i < len; ++i) {
            if (_guardians[i] == guardian) {
                _guardians[i] = _guardians[len - 1];
                _guardians.pop();
                break;
            }
        }
        isGuardian[guardian] = false;
        emit GuardianRemoved(guardian);
        _setThreshold(newThreshold);
    }

    function changeThreshold(uint256 newThreshold) external onlySelf {
        _setThreshold(newThreshold);
    }

    // --------------------------------------------------------------- internal

    function _message(uint256 n, address to, uint256 value, bytes memory data, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            MSIG_DOMAIN, block.chainid, address(this), n, deadline, keccak256(abi.encode(to, value, data))
        );
    }

    function _checkApprovals(bytes memory message, address[] calldata signers, bytes[] calldata sigs)
        internal
        view
    {
        uint256 count = signers.length;
        if (count != sigs.length) revert LengthMismatch(count, sigs.length);
        if (count < threshold) revert BelowThreshold(count, threshold);
        // M approvals must come from M different keys: two guardian accounts that
        // registered the same ML-DSA-87 key count once (one person, one seat).
        bytes32[] memory keyHashes = new bytes32[](count);
        address prev = address(0);
        for (uint256 i; i < count; ++i) {
            address s = signers[i];
            if (s <= prev) revert SignersNotSorted(s);
            keyHashes[i] = _verifySigner(s, sigs[i], message, keyHashes, i);
            prev = s;
        }
    }

    /// `s` is a guardian whose key differs from the first `n` keys in `seen` and signed `message`.
    function _verifySigner(address s, bytes calldata sig, bytes memory message, bytes32[] memory seen, uint256 n)
        internal
        view
        returns (bytes32 keyHash)
    {
        if (!isGuardian[s]) revert NotGuardian(s);
        bytes memory pk = _pqKey(s);
        keyHash = keccak256(pk);
        for (uint256 j; j < n; ++j) {
            if (seen[j] == keyHash) revert SharedKey(s);
        }
        if (!PQC_VERIFY.pqcVerify(pk, sig, message)) revert BadSignature(s);
    }

    function _addGuardian(address g) internal {
        if (g == address(0)) revert ZeroAddress();
        if (isGuardian[g]) revert DuplicateGuardian(g);
        _pqKey(g); // must hold a registered, possession-proven ML-DSA-87 key
        isGuardian[g] = true;
        _guardians.push(g);
        emit GuardianAdded(g);
    }

    function _setThreshold(uint256 t) internal {
        if (t == 0 || t > _guardians.length) revert InvalidThreshold(t, _guardians.length);
        if (t != threshold) {
            threshold = t;
            emit ThresholdChanged(t);
        }
    }
}
