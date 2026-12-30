// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LegacyClaim, ReadyClaim, MigratedWallet} from "../../src/part3/Claims.sol";

contract UpgradeGapTest is Test {
    LegacyClaim legacy;
    ReadyClaim ready;

    address alice;
    uint256 oldKey;
    address newSigner;
    uint256 newKey;

    function setUp() public {
        legacy = new LegacyClaim();
        ready = new ReadyClaim();

        (alice, oldKey) = makeAddrAndKey("alice");
        (newSigner, newKey) = makeAddrAndKey("alice-new-key");

        // Simulate a migration: same address, but the account now has code.
        MigratedWallet wallet = new MigratedWallet(newSigner);
        vm.etch(alice, address(wallet).code);
    }

    // 1. Today, the old key still passes an ECDSA-only check after the account has moved on.
    function test_LegacyCheckStillAcceptsTheOldKey() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(oldKey, legacy.digestFor(alice, 100));
        legacy.claim(alice, 100, v, r, s);
        assertEq(legacy.claimed(alice), 100);
    }

    // 2. And the new key can never pass it.
    function test_LegacyCheckRejectsTheNewKey() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(newKey, legacy.digestFor(alice, 100));
        vm.expectRevert("Invalid signature");
        legacy.claim(alice, 100, v, r, s);
    }

    // 3. The ready check asks the account, so the new key works.
    function test_ReadyCheckAcceptsTheNewKey() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(newKey, ready.digestFor(alice, 100));
        ready.claim(alice, 100, abi.encodePacked(r, s, v));
        assertEq(ready.claimed(alice), 100);
    }

    // 4. And the old key is rejected, without waiting for any protocol upgrade.
    function test_ReadyCheckRejectsTheOldKey() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(oldKey, ready.digestFor(alice, 100));
        vm.expectRevert("Invalid signature");
        ready.claim(alice, 100, abi.encodePacked(r, s, v));
    }

    // 5. Accounts without code keep working exactly as before.
    function test_ReadyCheckStillWorksForPlainAccounts() public {
        (address carol, uint256 carolKey) = makeAddrAndKey("carol");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(carolKey, ready.digestFor(carol, 100));
        ready.claim(carol, 100, abi.encodePacked(r, s, v));
        assertEq(ready.claimed(carol), 100);
    }
}
