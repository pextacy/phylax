// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {PqTimelock} from "../src/PqTimelock.sol";
import {PqRecovery} from "../src/PqRecovery.sol";
import {PqStream} from "../src/PqStream.sol";
import {PqEscrow} from "../src/PqEscrow.sol";
import {PqNotary} from "../src/PqNotary.sol";

/// Deploys the Phylax extension contracts (timelock, recovery, streams, escrow,
/// notary). The deployer key is passed at runtime (`--private-key` from the
/// owner's shell or keychain), never from a file. Without `--broadcast` this
/// only simulates, which is how the offline test suite runs it.
///
/// Env (all optional):
///   PHYLAX_OWNER         recovery owner and default proposer/guardian (default: the broadcaster)
///   TIMELOCK_DELAY       seconds (default 3600)
///   TIMELOCK_PROPOSERS   comma-separated addresses (default: the owner)
///   RECOVERY_GUARDIANS   comma-separated addresses (default: the owner, threshold 1)
///   RECOVERY_THRESHOLD   default 1
///   RECOVERY_DELAY       seconds (default 86400)
///   PHYLAX_EXT_ONLY      "timelock" | "recovery" | "stream" | "escrow" | "notary"
contract DeployExt is Script {
    function run() external {
        address owner = vm.envOr("PHYLAX_OWNER", msg.sender);
        string memory only = vm.envOr("PHYLAX_EXT_ONLY", string(""));
        bool all = bytes(only).length == 0;
        address[] memory dflt = new address[](1);
        dflt[0] = owner;

        vm.startBroadcast();
        if (all || _eq(only, "timelock")) {
            address[] memory proposers = vm.envOr("TIMELOCK_PROPOSERS", ",", dflt);
            PqTimelock t = new PqTimelock(vm.envOr("TIMELOCK_DELAY", uint256(3600)), proposers);
            console2.log("PqTimelock", address(t));
        }
        if (all || _eq(only, "recovery")) {
            address[] memory guardians = vm.envOr("RECOVERY_GUARDIANS", ",", dflt);
            PqRecovery r = new PqRecovery(
                owner,
                guardians,
                uint8(vm.envOr("RECOVERY_THRESHOLD", uint256(1))),
                uint64(vm.envOr("RECOVERY_DELAY", uint256(1 days)))
            );
            console2.log("PqRecovery", address(r));
        }
        if (all || _eq(only, "stream")) console2.log("PqStream", address(new PqStream()));
        if (all || _eq(only, "escrow")) console2.log("PqEscrow", address(new PqEscrow()));
        if (all || _eq(only, "notary")) console2.log("PqNotary", address(new PqNotary()));
        vm.stopBroadcast();
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
