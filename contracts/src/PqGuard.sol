// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// QoreChain post-quantum precompiles (active on the qorechain-diana testnet).
/// Interface as published in the official Build Before Q-Day kit
/// (github.com/qorechain/build-before-qday, workshop-2/01-qday-vault).
interface IQorePQC {
    /// ML-DSA-87 (FIPS 204) verification: 2592-byte key, 4627-byte signature.
    function pqcVerify(bytes calldata pubkey, bytes calldata signature, bytes calldata message)
        external
        view
        returns (bool valid);

    /// The ML-DSA-87 key an account registered on chain, and whether it proved possession.
    function pqcKeyStatus(address account)
        external
        view
        returns (bool registered, uint8 algorithmId, bytes memory pubkey, bool possessionProven);
}

/// @title PqKeys
/// @notice Reads an account's ML-DSA-87 key from QoreChain's PQC key registry
/// (`pqcKeyStatus`). Shared by PqGuard, PqMultisig and WardenFactory.
abstract contract PqKeys {
    IQorePQC internal constant PQC_VERIFY = IQorePQC(0x0000000000000000000000000000000000000a01);
    IQorePQC internal constant PQC_KEYS = IQorePQC(0x0000000000000000000000000000000000000a02);
    /// pqcKeyStatus algorithm id of ML-DSA-87 (FIPS 204); keys of any other scheme are refused.
    uint8 internal constant ML_DSA_87 = 1;

    error PqKeyNotRegistered(address account);
    error PqKeyNotProven(address account);
    error PqWrongAlgorithm(address account, uint8 algorithmId);

    /// The registered, possession-proven ML-DSA-87 key of `account`.
    function _pqKey(address account) internal view returns (bytes memory pubkey) {
        (bool registered, uint8 alg, bytes memory pk, bool proven) = PQC_KEYS.pqcKeyStatus(account);
        if (!registered || pk.length == 0) revert PqKeyNotRegistered(account);
        if (alg != ML_DSA_87) revert PqWrongAlgorithm(account, alg);
        if (!proven) revert PqKeyNotProven(account);
        return pk;
    }
}

/// @title PqGuard
/// @notice Shared base for every Phylax contract: an action is authorised by an
/// ML-DSA-87 signature from a QoreChain account, verified on chain with the
/// `pqcVerify` precompile against the key that account registered (and proved)
/// in the chain's own PQC key registry (`pqcKeyStatus`).
///
/// The signed bytes are domain-separated and single-use:
///   "PHYLAX-PQ-v1" || chainId || contract || action || signer || nonce || deadline || keccak256(args)
/// so an approval is valid for one action, with one set of arguments, on one
/// contract, on one chain, once, and only until its deadline.
abstract contract PqGuard is PqKeys {
    bytes12 internal constant PQ_DOMAIN = "PHYLAX-PQ-v1";

    /// Per-signer nonce: every accepted PQ approval increments it.
    mapping(address => uint256) public pqNonce;

    event PqApproved(address indexed signer, bytes32 indexed action, uint256 nonce);

    error BadPqSignature();
    error PqApprovalExpired(uint256 deadline);

    /// The exact bytes `signer` must sign with ML-DSA-87 to authorise `action`
    /// with ABI-encoded `args`, valid until `deadline` (unix seconds).
    function pqMessage(address signer, bytes32 action, bytes memory args, uint256 deadline)
        public
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            PQ_DOMAIN, block.chainid, address(this), action, signer, pqNonce[signer], deadline, keccak256(args)
        );
    }

    /// Verify an ML-DSA-87 approval and consume the signer's nonce
    /// (checks, then effects: the nonce moves before any external call the caller makes).
    function _requirePq(address signer, bytes32 action, bytes memory args, uint256 deadline, bytes calldata sig)
        internal
    {
        if (block.timestamp > deadline) revert PqApprovalExpired(deadline);
        bytes memory pk = _pqKey(signer);
        bytes memory message = pqMessage(signer, action, args, deadline);
        if (!PQC_VERIFY.pqcVerify(pk, sig, message)) revert BadPqSignature();
        uint256 n = pqNonce[signer];
        pqNonce[signer] = n + 1;
        emit PqApproved(signer, action, n);
    }
}
