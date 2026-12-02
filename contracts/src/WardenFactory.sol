// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PqKeys} from "./PqGuard.sol";
import {WardenAccount} from "./WardenAccount.sol";

/// @title WardenFactory
/// @notice Deploys WardenAccount instances with CREATE2, so an owner's account
/// address is known (and can be funded or shown in a UI) before it exists.
///
/// - Address = CREATE2(factory, keccak256(owner, salt), WardenAccount(owner) init code).
/// - The owner must already hold a registered, possession-proven ML-DSA-87 key in
///   QoreChain's PQC registry: an account whose owner cannot sign post-quantum
///   approvals would be frozen from birth.
/// - Anyone may pay to create an account for an owner (a relayer, a sponsor, the
///   owner itself). That grants no control: every owner action of the account
///   needs the owner's ML-DSA-87 signature. `msg.value` becomes the account's
///   initial treasury.
contract WardenFactory is PqKeys {
    mapping(address owner => address[]) internal _accounts;
    /// True for every account this factory deployed.
    mapping(address account => bool) public isWarden;

    event AccountCreated(address indexed owner, address indexed account, bytes32 salt);

    error ZeroOwner();
    error AccountAlreadyExists(address account);

    /// Deploy a WardenAccount for `owner`, forwarding `msg.value` as its treasury.
    function createAccount(address owner, bytes32 salt) external payable returns (WardenAccount account) {
        if (owner == address(0)) revert ZeroOwner();
        _pqKey(owner); // reverts PqKeyNotRegistered / PqKeyNotProven
        address predicted = predict(owner, salt);
        if (predicted.code.length != 0) revert AccountAlreadyExists(predicted);

        account = new WardenAccount{salt: _salt(owner, salt), value: msg.value}(owner);
        _accounts[owner].push(address(account));
        isWarden[address(account)] = true;
        emit AccountCreated(owner, address(account), salt);
    }

    /// The address `createAccount(owner, salt)` deploys to.
    function predict(address owner, bytes32 salt) public view returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(WardenAccount).creationCode, abi.encode(owner)));
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(owner, salt), initHash))))
        );
    }

    /// Every account deployed for `owner`, in creation order.
    function accountsOf(address owner) external view returns (address[] memory) {
        return _accounts[owner];
    }

    function _salt(address owner, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(owner, salt));
    }
}
