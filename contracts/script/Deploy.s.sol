// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {WardenAccount} from "../src/WardenAccount.sol";
import {PhylaxVault} from "../src/PhylaxVault.sol";
import {PhylaxMailbox} from "../src/PhylaxMailbox.sol";
import {KeyRegistry} from "../src/KeyRegistry.sol";
import {PhylaxToken} from "../src/PhylaxToken.sol";
import {InvoiceBook} from "../src/InvoiceBook.sol";
import {CrossVmReceipts} from "../src/CrossVmReceipts.sol";
import {WardenFactory} from "../src/WardenFactory.sol";

/// Deploys the Phylax contracts. The deployer key is passed at runtime
/// (`--private-key` from the owner's shell or keychain), never from a file.
///
/// Env (all optional except where noted):
///   PHYLAX_OWNER        owner of WardenAccount and PhylaxVault (default: the broadcaster)
///   PHYLAX_GUARDIAN     vault guardian (default: the owner)
///   WARDEN_FUND_WEI     initial treasury of the WardenAccount (default 0)
///   VAULT_FUND_WEI      initial deposit of the vault (default 0)
///   VAULT_THRESHOLD_WEI classical-withdrawal threshold (default 0.1 ether)
///   VAULT_TIMELOCK      guardian-rotation timelock in seconds (default 120)
///   PHYLAX_ONLY         "warden" | "vault" | "mailbox" | "keys" | "token" | "invoices" | "crossvm" | "factory"
///   NATIVE_RECEIPTS     approved Native receipts contract (default: qday-receipts on diana)
contract Deploy is Script {
    function run() external {
        address owner = vm.envOr("PHYLAX_OWNER", msg.sender);
        address guardian = vm.envOr("PHYLAX_GUARDIAN", owner);
        string memory only = vm.envOr("PHYLAX_ONLY", string(""));
        bool all = bytes(only).length == 0;

        vm.startBroadcast();
        if (all || _eq(only, "mailbox")) {
            PhylaxMailbox mailbox = new PhylaxMailbox();
            console2.log("PhylaxMailbox", address(mailbox));
        }
        if (all || _eq(only, "keys")) console2.log("KeyRegistry", address(new KeyRegistry()));
        if (all || _eq(only, "token")) console2.log("PhylaxToken", address(new PhylaxToken()));
        if (all || _eq(only, "invoices")) console2.log("InvoiceBook", address(new InvoiceBook()));
        if (all || _eq(only, "crossvm")) {
            string memory receipts =
                vm.envOr("NATIVE_RECEIPTS", string("qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8"));
            console2.log("CrossVmReceipts", address(new CrossVmReceipts(receipts)));
        }
        if (all || _eq(only, "factory")) console2.log("WardenFactory", address(new WardenFactory()));
        if (all || _eq(only, "warden")) {
            WardenAccount warden = new WardenAccount{value: vm.envOr("WARDEN_FUND_WEI", uint256(0))}(owner);
            console2.log("WardenAccount", address(warden));
        }
        if (all || _eq(only, "vault")) {
            PhylaxVault vault = new PhylaxVault{value: vm.envOr("VAULT_FUND_WEI", uint256(0))}(
                owner,
                guardian,
                vm.envOr("VAULT_THRESHOLD_WEI", uint256(0.1 ether)),
                uint64(vm.envOr("VAULT_TIMELOCK", uint256(120)))
            );
            console2.log("PhylaxVault", address(vault));
        }
        vm.stopBroadcast();
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
