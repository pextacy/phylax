// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

/// Stand-in for QoreChain's precompiles on Foundry's local EVM (which has none),
/// following the pattern of the official kit (workshop-2/01-qday-vault).
///
/// pqcKeyStatus: each account's key is `abi.encodePacked("pk", account)` when the
/// account is registered (set by the test). pqcVerify: a signature is valid when it
/// equals keccak256("ok", pubkey, message). The real precompiles verify ML-DSA-87
/// on the testnet; these mocks test the contracts' logic around them.
contract MockPqc {
    mapping(address => uint8) public state; // 0 none, 1 registered, 2 registered + proven

    function setState(address a, uint8 s) external {
        state[a] = s;
    }

    function pqcVerify(bytes calldata pubkey, bytes calldata signature, bytes calldata message) external pure returns (bool) {
        return keccak256(signature) == keccak256(abi.encodePacked(keccak256(abi.encodePacked("ok", pubkey, message))));
    }

    function pqcKeyStatus(address account) external view returns (bool, uint8, bytes memory, bool) {
        uint8 s = state[account];
        return (s > 0, 1, s > 0 ? abi.encodePacked("pk", account) : bytes(""), s == 2);
    }
}

abstract contract PqTest is Test {
    address constant PQC_VERIFY = 0x0000000000000000000000000000000000000a01;
    address constant PQC_KEYS = 0x0000000000000000000000000000000000000a02;
    MockPqc keys;

    function _installPqc() internal {
        MockPqc impl = new MockPqc();
        vm.etch(PQC_VERIFY, address(impl).code);
        vm.etch(PQC_KEYS, address(impl).code);
        keys = MockPqc(PQC_KEYS);
    }

    function _register(address a) internal {
        keys.setState(a, 2);
    }

    /// The mock "ML-DSA-87 signature" of `signer` over `message`.
    function _sig(address signer, bytes memory message) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked("ok", abi.encodePacked("pk", signer), message)));
    }
}
