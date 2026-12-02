// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PhylaxMailbox
/// @notice A public dead-drop for post-quantum sealed envelopes, addressed to
/// QoreChain accounts. The contract never sees plaintext: envelopes are sealed
/// client-side (ML-KEM-1024 + X25519 hybrid, AES-256-GCM via QoreSeal) before
/// they are posted. Envelope and card bytes live only in event logs; storage keeps
/// just who posted each envelope and who it was addressed to.
///
/// Records:
/// - `CardPublished`: an account's QoreSeal recipient card (JSON), signed by the
///   account's secp256k1 AND ML-DSA-87 keys. It binds the account's ML-KEM-1024
///   key (registered in the chain's native KEM registry) and its X25519 key to
///   the account. Readers verify the card against the keys on chain, so a
///   forged card is useless; `msg.sender` is recorded for indexing only.
/// - `CardRevoked`: the account withdraws its card (e.g. a KEM key leaked).
///   Readers treat the LATEST of CardPublished / CardRevoked for an account as
///   current: after a revocation, nobody should seal to that account until it
///   publishes a new card. Only the account itself can revoke (msg.sender).
/// - `Posted` + `Delivered`: one envelope, delivered to one or more recipients.
///   The sender and the recipient set are also kept in storage, so a recipient
///   can `acknowledge` receipt on chain (a signed, timestamped read receipt that
///   nobody else can forge for them, since it is bound to msg.sender).
contract PhylaxMailbox {
    uint256 public constant MAX_ENVELOPE = 64 * 1024;
    /// A QoreSeal card carries an ML-DSA-87 public key reference and a 4627-byte
    /// ML-DSA-87 signature, JSON-encoded: about 6.8 KB. 16 KB leaves room for growth.
    uint256 public constant MAX_CARD = 16 * 1024;
    uint256 public constant MAX_RECIPIENTS = 16;

    uint256 public count;

    /// Who posted envelope `id` (zero address for an unknown id).
    mapping(uint256 => address) public postedBy;
    /// Number of distinct recipients of envelope `id` (0 for an unknown id).
    mapping(uint256 => uint256) public recipientsCount;
    /// Whether `account` was a recipient of envelope `id`.
    mapping(uint256 => mapping(address => bool)) public isRecipient;
    /// Whether `account` has acknowledged envelope `id`.
    mapping(uint256 => mapping(address => bool)) public acknowledged;

    event CardPublished(address indexed account, bytes card);
    event Posted(uint256 indexed id, address indexed from, bytes32 indexed topic, address[] to, bytes envelope);
    event Delivered(address indexed to, uint256 indexed id, address indexed from, bytes32 topic);
    event Acknowledged(uint256 indexed id, address indexed recipient);
    event CardRevoked(address indexed account);

    error EmptyEnvelope();
    error EnvelopeTooLarge(uint256 size);
    error CardTooLarge(uint256 size);
    error EmptyCard();
    error BadRecipients();
    error NotRecipient(uint256 id, address caller);
    error AlreadyAcknowledged(uint256 id, address caller);

    function publishCard(bytes calldata card) external {
        if (card.length == 0) revert EmptyCard();
        if (card.length > MAX_CARD) revert CardTooLarge(card.length);
        emit CardPublished(msg.sender, card);
    }

    /// Withdraw the caller's recipient card. Readers must stop sealing to the
    /// caller until a newer CardPublished appears.
    function revokeCard() external {
        emit CardRevoked(msg.sender);
    }

    /// Post a sealed envelope. `topic` lets applications filter (e.g. keccak256("seal.file")).
    function post(address[] calldata to, bytes32 topic, bytes calldata envelope) external returns (uint256 id) {
        if (envelope.length == 0) revert EmptyEnvelope();
        if (envelope.length > MAX_ENVELOPE) revert EnvelopeTooLarge(envelope.length);
        if (to.length == 0 || to.length > MAX_RECIPIENTS) revert BadRecipients();
        id = ++count;
        postedBy[id] = msg.sender;
        uint256 unique;
        emit Posted(id, msg.sender, topic, to, envelope);
        for (uint256 i = 0; i < to.length; i++) {
            if (isRecipient[id][to[i]]) continue; // one Delivered per distinct recipient
            isRecipient[id][to[i]] = true;
            unique++;
            emit Delivered(to[i], id, msg.sender, topic);
        }
        recipientsCount[id] = unique;
    }

    /// Record on chain that the caller (a recipient of `id`) received the envelope.
    /// Once per recipient per envelope.
    function acknowledge(uint256 id) external {
        if (!isRecipient[id][msg.sender]) revert NotRecipient(id, msg.sender);
        if (acknowledged[id][msg.sender]) revert AlreadyAcknowledged(id, msg.sender);
        acknowledged[id][msg.sender] = true;
        emit Acknowledged(id, msg.sender);
    }
}
