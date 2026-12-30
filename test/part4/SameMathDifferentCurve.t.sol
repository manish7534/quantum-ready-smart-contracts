// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

/// The P-256 precompile at 0x100 exists from the Osaka upgrade on, so this test runs on that version.
/// forge-config: default.evm_version = "osaka"
contract SameMathDifferentCurveTest is Test {
    bytes32 constant DIGEST = keccak256("transfer 10 ETH to Bob");

    // A normal Ethereum key: ECDSA on the secp256k1 curve, checked by precompile 0x01.
    function test_EthereumKey_secp256k1() public {
        (address alice, uint256 key) = makeAddrAndKey("alice");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, DIGEST);

        assertEq(ecrecover(DIGEST, v, r, s), alice);
    }

    // A passkey-style key: ECDSA on the P-256 curve, checked by precompile 0x100.
    function test_PasskeyKey_P256() public view {
        uint256 key = uint256(keccak256("alice-passkey"));
        (uint256 qx, uint256 qy) = vm.publicKeyP256(key);
        (bytes32 r, bytes32 s) = vm.signP256(key, DIGEST);

        (bool ok, bytes memory out) = address(0x100).staticcall(abi.encode(DIGEST, r, s, qx, qy));

        assertTrue(ok);
        assertEq(out.length, 32, "P-256 precompile not available: set evm_version to osaka");
        assertEq(abi.decode(out, (uint256)), 1);
    }

    // The same passkey-style signature, with one byte of the message changed.
    function test_PasskeyKey_RejectsAChangedMessage() public view {
        uint256 key = uint256(keccak256("alice-passkey"));
        (uint256 qx, uint256 qy) = vm.publicKeyP256(key);
        (bytes32 r, bytes32 s) = vm.signP256(key, DIGEST);

        bytes32 other = keccak256("transfer 10 ETH to Eve");
        (, bytes memory out) = address(0x100).staticcall(abi.encode(other, r, s, qx, qy));

        assertEq(out.length, 0);
    }
}
