// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

contract AddressVsPublicKeyTest is Test {
    // The address is the last 20 bytes of keccak256(public key).
    function test_AddressIsHashOfPublicKey() public {
        Vm.Wallet memory alice = vm.createWallet("alice");

        bytes32 hash = keccak256(abi.encode(alice.publicKeyX, alice.publicKeyY));
        address derived = address(uint160(uint256(hash)));

        assertEq(derived, alice.addr);
    }

    // One signature is enough for anyone to work out who signed.
    function test_OneSignatureRevealsTheSigner() public {
        Vm.Wallet memory alice = vm.createWallet("alice");

        bytes32 digest = keccak256("any message at all");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(alice.privateKey, digest);

        assertEq(ecrecover(digest, v, r, s), alice.addr);
    }
}
