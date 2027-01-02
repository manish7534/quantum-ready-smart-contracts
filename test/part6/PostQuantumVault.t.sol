// SPDX-License-Identifier: UNLICENSED
// Copyright (c) 2026 Manish Verma. All rights reserved. Review only: see the LICENSE file in this folder.
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LegacyVault, AgileVault, ISignatureVerifier, WotsVerifier, WotsVerifierFast} from "../../src/part6/PostQuantumVault.sol";

/// Test-only signer. A real wallet does this off-chain and keeps the seed secret.
library WotsTestSigner {
    function secret(bytes32 seed, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, i));
    }

    function chain(bytes32 x, uint256 steps) internal pure returns (bytes32) {
        for (uint256 k = 0; k < steps; k++) {
            x = keccak256(abi.encodePacked(x));
        }
        return x;
    }

    /// 64 message digits followed by 3 checksum digits, each 0..15.
    function digits(bytes32 digest) internal pure returns (uint256[67] memory d) {
        uint256 checksum;
        for (uint256 i = 0; i < 64; i++) {
            d[i] = (uint256(digest) >> (4 * (63 - i))) & 0xf;
            checksum += 15 - d[i];
        }
        for (uint256 j = 0; j < 3; j++) {
            d[64 + j] = (checksum >> (4 * (2 - j))) & 0xf;
        }
    }

    function keyHash(bytes32 seed) internal pure returns (bytes32) {
        bytes32[67] memory ends;
        for (uint256 i = 0; i < 67; i++) {
            ends[i] = chain(secret(seed, i), 15);
        }
        return keccak256(abi.encodePacked(ends));
    }

    function sign(bytes32 seed, bytes32 digest) internal pure returns (bytes memory sig) {
        uint256[67] memory d = digits(digest);
        sig = new bytes(67 * 32);
        for (uint256 i = 0; i < 67; i++) {
            setPart(sig, i, chain(secret(seed, i), d[i]));
        }
    }

    function getPart(bytes memory sig, uint256 i) internal pure returns (bytes32 part) {
        assembly ("memory-safe") {
            part := mload(add(add(sig, 32), mul(i, 32)))
        }
    }

    function setPart(bytes memory sig, uint256 i, bytes32 part) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(sig, 32), mul(i, 32)), part)
        }
    }
}

contract PostQuantumVaultTest is Test {
    address payable private constant RECIPIENT = payable(address(0xBEEF));
    uint256 private constant AMOUNT = 0.1 ether;

    bytes32 private seed0 = keccak256("demo key 0");
    bytes32 private seed1 = keccak256("demo key 1");
    bytes32 private seed2 = keccak256("demo key 2");

    WotsVerifier private verifier;
    WotsVerifierFast private fastVerifier;
    AgileVault private vault;

    function setUp() public {
        vm.deal(address(this), 10 ether);
        verifier = new WotsVerifier();
        fastVerifier = new WotsVerifierFast();
        vault = new AgileVault{value: 1 ether}(verifier, WotsTestSigner.keyHash(seed0));
    }

    // ---------- The baseline: an ECDSA vault ----------

    function test_Legacy_EcdsaWithdraw() public {
        uint256 privateKey = 0xA11CE;
        LegacyVault legacy = new LegacyVault{value: 1 ether}(vm.addr(privateKey));

        bytes32 digest = keccak256(abi.encode(address(legacy), block.chainid, uint256(0), RECIPIENT, AMOUNT));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);

        legacy.withdraw(RECIPIENT, AMOUNT, v, r, s);
        assertEq(RECIPIENT.balance, AMOUNT);
    }

    // ---------- The same withdrawal, approved by a hash-based signature ----------

    function test_Wots_WithdrawAndRotateKey() public {
        bytes32 next = WotsTestSigner.keyHash(seed1);
        bytes32 digest = vault.withdrawDigest(RECIPIENT, AMOUNT, next);
        bytes memory sig = WotsTestSigner.sign(seed0, digest);

        assertEq(sig.length, 2144);
        vault.withdraw(RECIPIENT, AMOUNT, next, sig);

        assertEq(RECIPIENT.balance, AMOUNT);
        assertEq(vault.keyHash(), next);
    }

    function test_Wots_RejectsTamperedAmount() public {
        bytes32 next = WotsTestSigner.keyHash(seed1);
        bytes memory sig = WotsTestSigner.sign(seed0, vault.withdrawDigest(RECIPIENT, AMOUNT, next));

        vm.expectRevert(bytes("bad signature"));
        vault.withdraw(RECIPIENT, 2 * AMOUNT, next, sig);
    }

    function test_Wots_RejectsFlippedByte() public view {
        bytes32 digest = vault.withdrawDigest(RECIPIENT, AMOUNT, WotsTestSigner.keyHash(seed1));
        bytes memory sig = WotsTestSigner.sign(seed0, digest);
        sig[100] = bytes1(uint8(sig[100]) ^ 0x01);

        assertFalse(verifier.verify(vault.keyHash(), digest, sig));
        assertFalse(fastVerifier.verify(vault.keyHash(), digest, sig));
    }

    /// Raise one digit of the message and hash that signature part forward.
    /// Without the checksum, this forgery would pass.
    function test_Wots_RejectsHashForwardForgery() public view {
        bytes32 key = WotsTestSigner.keyHash(seed0);
        bytes32 digest = bytes32(uint256(0x1234) << 240); // the first digit is 1
        bytes memory sig = WotsTestSigner.sign(seed0, digest);
        assertTrue(verifier.verify(key, digest, sig));

        bytes32 forgedDigest = bytes32(uint256(digest) + (uint256(1) << 252)); // the first digit is now 2
        WotsTestSigner.setPart(sig, 0, WotsTestSigner.chain(WotsTestSigner.getPart(sig, 0), 1));

        assertFalse(verifier.verify(key, forgedDigest, sig));
        assertFalse(fastVerifier.verify(key, forgedDigest, sig));
    }

    /// Why a key must sign only once: two signatures from one key can be enough to forge a third.
    function test_Wots_TwoSignaturesAllowAForgery() public view {
        bytes32 key = WotsTestSigner.keyHash(seed0);

        // Two messages signed with the same key. Their digits are chosen so that, together,
        // the two signatures reveal the starting value of every message chain.
        bytes32 a = bytes32(uint256(type(uint128).max)); // 32 digits of 0, then 32 digits of F
        bytes32 b = bytes32(uint256(type(uint128).max) << 128); // 32 digits of F, then 32 digits of 0
        bytes memory sigA = WotsTestSigner.sign(seed0, a);
        bytes memory sigB = WotsTestSigner.sign(seed0, b);

        // A third message that the owner never signed. Its checksum equals that of a and b.
        bytes32 c = bytes32(uint256(0x7878787878787878787878787878787878787878787878787878787878787878));
        uint256[67] memory d = WotsTestSigner.digits(c);

        // The forger uses only the two public signatures. No secret is needed.
        bytes memory forged = new bytes(2144);
        for (uint256 i = 0; i < 67; i++) {
            bytes32 part;
            if (i < 32) part = WotsTestSigner.chain(WotsTestSigner.getPart(sigA, i), d[i]); // a has digit 0 here
            else if (i < 64) part = WotsTestSigner.chain(WotsTestSigner.getPart(sigB, i), d[i]); // b has digit 0 here
            else part = WotsTestSigner.getPart(sigA, i); // the checksum digits are the same
            WotsTestSigner.setPart(forged, i, part);
        }

        assertTrue(verifier.verify(key, c, forged));
        assertTrue(fastVerifier.verify(key, c, forged));
    }

    /// The vault's answer: every signature names the next key, and the old key stops working.
    function test_Wots_RejectsReusedKey() public {
        bytes32 k1 = WotsTestSigner.keyHash(seed1);
        bytes32 k2 = WotsTestSigner.keyHash(seed2);

        vault.withdraw(RECIPIENT, AMOUNT, k1, WotsTestSigner.sign(seed0, vault.withdrawDigest(RECIPIENT, AMOUNT, k1)));

        // seed0 is finished now. Only seed1 may sign.
        bytes32 digest = vault.withdrawDigest(RECIPIENT, AMOUNT, k2);
        bytes memory oldKeySig = WotsTestSigner.sign(seed0, digest);
        vm.expectRevert(bytes("bad signature"));
        vault.withdraw(RECIPIENT, AMOUNT, k2, oldKeySig);

        vault.withdraw(RECIPIENT, AMOUNT, k2, WotsTestSigner.sign(seed1, digest));
        assertEq(RECIPIENT.balance, 2 * AMOUNT);
    }

    // ---------- The scheme itself can be replaced, under the current key ----------

    function test_SetVerifier_SwitchesToTheFastVerifier() public {
        bytes32 k1 = WotsTestSigner.keyHash(seed1);
        bytes32 k2 = WotsTestSigner.keyHash(seed2);

        vault.setVerifier(fastVerifier, k1, WotsTestSigner.sign(seed0, vault.setVerifierDigest(fastVerifier, k1)));
        assertEq(address(vault.verifier()), address(fastVerifier));
        assertEq(vault.keyHash(), k1);

        // The next withdrawal is checked by the new verifier.
        vault.withdraw(RECIPIENT, AMOUNT, k2, WotsTestSigner.sign(seed1, vault.withdrawDigest(RECIPIENT, AMOUNT, k2)));
        assertEq(RECIPIENT.balance, AMOUNT);
    }

    // ---------- Both verifiers must always give the same answer ----------

    function testFuzz_FastVerifierMatchesReadable(bytes32 seed, bytes32 digest, uint16 position, uint8 flip)
        public
        view
    {
        bytes32 key = WotsTestSigner.keyHash(seed);
        bytes memory sig = WotsTestSigner.sign(seed, digest);

        // A valid signature passes both.
        assertTrue(verifier.verify(key, digest, sig));
        assertTrue(fastVerifier.verify(key, digest, sig));

        // A different message fails both.
        bytes32 other = keccak256(abi.encodePacked(digest));
        assertFalse(verifier.verify(key, other, sig));
        assertFalse(fastVerifier.verify(key, other, sig));

        // A damaged signature fails both.
        position = uint16(bound(position, 0, sig.length - 1));
        flip = uint8(bound(flip, 1, 255));
        sig[position] = bytes1(uint8(sig[position]) ^ flip);
        assertFalse(verifier.verify(key, digest, sig));
        assertFalse(fastVerifier.verify(key, digest, sig));
    }

    function testFuzz_VerifiersAgreeOnRandomInput(bytes32 key, bytes32 digest, bytes32 fill, uint16 length)
        public
        view
    {
        length = uint16(bound(length, 2100, 2200));
        bytes memory sig = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            sig[i] = fill[i % 32];
        }
        assertEq(verifier.verify(key, digest, sig), fastVerifier.verify(key, digest, sig));
    }

    function test_EdgeDigests() public view {
        bytes32[3] memory edge = [bytes32(0), bytes32(type(uint256).max), bytes32(uint256(0xF) << 252)];
        bytes32 key = WotsTestSigner.keyHash(seed0);
        for (uint256 i = 0; i < edge.length; i++) {
            bytes memory sig = WotsTestSigner.sign(seed0, edge[i]);
            assertTrue(verifier.verify(key, edge[i], sig));
            assertTrue(fastVerifier.verify(key, edge[i], sig));
        }
    }

    // ---------- Cost ----------
    //
    //   forge test --gas-report --isolate --match-test test_Cost_Legacy
    //   forge test --gas-report --isolate --match-test test_Cost_Readable
    //   forge test --gas-report --isolate --match-test test_Cost_Fast
    //
    // With --isolate, every call below runs as its own transaction. In the report, the
    // "withdraw" row is then a whole transaction and the "verify" row is the check alone.

    uint256 private constant COST_RUNS = 100;

    function _costSeed(uint256 i) private pure returns (bytes32) {
        return keccak256(abi.encode("cost key", i));
    }

    function _withdrawManyTimes(ISignatureVerifier anyVerifier) private {
        vm.deal(RECIPIENT, 1 wei); // the recipient account already exists
        AgileVault costVault = new AgileVault{value: 1 ether}(anyVerifier, WotsTestSigner.keyHash(_costSeed(0)));

        for (uint256 i = 0; i < COST_RUNS; i++) {
            bytes32 next = WotsTestSigner.keyHash(_costSeed(i + 1));
            bytes32 digest = costVault.withdrawDigest(RECIPIENT, 1 gwei, next);
            costVault.withdraw(RECIPIENT, 1 gwei, next, WotsTestSigner.sign(_costSeed(i), digest));
        }
    }

    function test_Cost_Readable() public {
        _withdrawManyTimes(verifier);
    }

    function test_Cost_Fast() public {
        _withdrawManyTimes(fastVerifier);
    }

    function test_Cost_Legacy() public {
        vm.deal(RECIPIENT, 1 wei);
        uint256 privateKey = 0xA11CE;
        LegacyVault legacy = new LegacyVault{value: 1 ether}(vm.addr(privateKey));

        for (uint256 i = 0; i < COST_RUNS; i++) {
            bytes32 digest = keccak256(abi.encode(address(legacy), block.chainid, i, RECIPIENT, uint256(1 gwei)));
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
            legacy.withdraw(RECIPIENT, 1 gwei, v, r, s);
        }
    }
}
