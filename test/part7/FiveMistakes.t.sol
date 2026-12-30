// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    IERC1271,
    HashVerifier,
    SideDoorWallet,
    ClosedDoorWallet,
    SignedAllowance,
    EcdsaWallet,
    HashWallet,
    SignatureGate
} from "../../src/part7/FiveMistakes.sol";

/// Test-only signer for the one-time hash-based key. A real wallet does this off-chain.
library OneTimeSigner {
    function keyHash(bytes32 seed) internal pure returns (bytes32) {
        bytes32[67] memory ends;
        for (uint256 i = 0; i < 67; i++) {
            ends[i] = _hashTimes(_secret(seed, i), 15);
        }
        return keccak256(abi.encodePacked(ends));
    }

    function sign(bytes32 seed, bytes32 digest) internal pure returns (bytes memory) {
        bytes32[67] memory parts;
        uint256 checksum;
        for (uint256 i = 0; i < 64; i++) {
            uint256 d = (uint256(digest) >> (252 - 4 * i)) & 0xf;
            checksum += 15 - d;
            parts[i] = _hashTimes(_secret(seed, i), d);
        }
        for (uint256 j = 0; j < 3; j++) {
            parts[64 + j] = _hashTimes(_secret(seed, 64 + j), (checksum >> (8 - 4 * j)) & 0xf);
        }
        return abi.encodePacked(parts);
    }

    function _secret(bytes32 seed, uint256 i) private pure returns (bytes32) {
        return keccak256(abi.encode(seed, i));
    }

    function _hashTimes(bytes32 x, uint256 times) private pure returns (bytes32) {
        for (uint256 k = 0; k < times; k++) {
            x = keccak256(abi.encodePacked(x));
        }
        return x;
    }
}

contract FiveMistakesTest is Test {
    bytes4 private constant MAGIC = IERC1271.isValidSignature.selector;

    // ECDSA keys. In every "mistake" test, assume an attacker has worked out OLD_KEY or GUARDIAN_KEY.
    uint256 private constant OLD_KEY = 0xA11CE;
    uint256 private constant NEW_KEY = 0xB0B;
    uint256 private constant GUARDIAN_KEY = 0x6A4D;

    // Hash-based keys, each from its own seed.
    bytes32 private ownerSeed = keccak256("owner key 0");
    bytes32 private ownerSeed1 = keccak256("owner key 1");
    bytes32 private guardianSeed = keccak256("guardian key 0");
    bytes32 private guardianSeed1 = keccak256("guardian key 1");
    bytes32 private thiefSeed = keccak256("thief key");

    address payable private constant THIEF = payable(address(0xBAD));
    address payable private constant FRIEND = payable(address(0xF00D));
    address private constant SPENDER = address(0x5BE4D);

    HashVerifier private verifier;
    SignedAllowance private token;

    function setUp() public {
        vm.deal(address(this), 10 ether);
        verifier = new HashVerifier();
        token = new SignedAllowance();
    }

    // ---------- Mistake 1: the side door ----------

    /// The main key is hash-based, but the guardian is ECDSA.
    /// Whoever has the guardian's ECDSA key owns the wallet.
    function test_Mistake1_GuardianKeyOpensTheSideDoor() public {
        SideDoorWallet wallet =
            new SideDoorWallet{value: 1 ether}(verifier, OneTimeSigner.keyHash(ownerSeed), vm.addr(GUARDIAN_KEY));

        // The attacker never touches the owner's hash-based key. The guardian's ECDSA key is enough.
        bytes32 thiefKey = OneTimeSigner.keyHash(thiefSeed);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_KEY, wallet.recoverDigest(thiefKey));
        wallet.recover(thiefKey, v, r, s);

        // The wallet now obeys the attacker's key.
        bytes32 digest = wallet.sendDigest(THIEF, 1 ether, bytes32(0));
        wallet.send(THIEF, 1 ether, bytes32(0), OneTimeSigner.sign(thiefSeed, digest));
        assertEq(THIEF.balance, 1 ether);
    }

    /// The fix: recovery needs a hash-based signature too, so no ECDSA key can change the wallet.
    function test_Fix1_RecoveryUsesTheSameKindOfKey() public {
        ClosedDoorWallet wallet = new ClosedDoorWallet{value: 1 ether}(
            verifier, OneTimeSigner.keyHash(ownerSeed), OneTimeSigner.keyHash(guardianSeed)
        );
        bytes32 newKey = OneTimeSigner.keyHash(ownerSeed1);
        bytes32 nextGuardian = OneTimeSigner.keyHash(guardianSeed1);
        bytes32 digest = wallet.recoverDigest(newKey, nextGuardian);

        // A signature from any other key is refused.
        bytes memory wrong = OneTimeSigner.sign(thiefSeed, digest);
        vm.expectRevert(bytes("not the guardian"));
        wallet.recover(newKey, nextGuardian, wrong);

        // The guardian's hash-based key recovers the wallet.
        wallet.recover(newKey, nextGuardian, OneTimeSigner.sign(guardianSeed, digest));
        assertEq(wallet.keyHash(), newKey);
        assertEq(wallet.guardianKeyHash(), nextGuardian);
    }

    // ---------- Mistake 2: old signatures are still out there ----------

    /// A permit signed long ago, with no real deadline, still works after the owner has moved on.
    function test_Mistake2_OldPermitOutlivesTheMigration() public {
        address alice = vm.addr(OLD_KEY);
        uint256 deadline = type(uint256).max;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OLD_KEY, token.permitDigest(alice, SPENDER, 100 ether, deadline));

        // A year later Alice uses a new key. Nobody told this contract.
        vm.warp(block.timestamp + 365 days);
        token.permit(alice, SPENDER, 100 ether, deadline, v, r, s);
        assertEq(token.allowance(alice, SPENDER), 100 ether);
    }

    /// The fix: cancel everything signed so far, as a step of the migration.
    function test_Fix2_InvalidateKillsEverythingSignedBefore() public {
        address alice = vm.addr(OLD_KEY);
        uint256 deadline = type(uint256).max;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OLD_KEY, token.permitDigest(alice, SPENDER, 100 ether, deadline));

        vm.prank(alice);
        token.invalidateSignatures();

        vm.expectRevert(bytes("bad signature"));
        token.permit(alice, SPENDER, 100 ether, deadline, v, r, s);
    }

    /// Cancelling is not enough where the old key itself is still believed.
    function test_Mistake2_OldKeyStillSignsWhereAccountCodeIsIgnored() public {
        address alice = vm.addr(OLD_KEY);

        // Alice's account now runs wallet code that trusts only her new hash-based key.
        vm.etch(alice, address(new HashWallet(verifier, OneTimeSigner.keyHash(ownerSeed))).code);
        vm.prank(alice);
        token.invalidateSignatures();

        // Someone who has the OLD key signs a brand-new permit.
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = token.permitDigest(alice, THIEF, 100 ether, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OLD_KEY, digest);

        // Alice's own account says no...
        assertTrue(IERC1271(alice).isValidSignature(digest, abi.encodePacked(r, s, v)) != MAGIC);

        // ...but this contract never asks the account. ecrecover does not look at account code today.
        token.permit(alice, THIEF, 100 ether, deadline, v, r, s);
        assertEq(token.allowance(alice, THIEF), 100 ether);
    }

    // ---------- Mistake 3: locking yourself out ----------

    /// A wallet with no ECDSA key cannot produce v, r, s. It can never use this permit.
    function test_Mistake3_EcdsaOnlyPermitLocksOutTheNewWallet() public {
        HashWallet wallet = new HashWallet(verifier, OneTimeSigner.keyHash(ownerSeed));
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = token.permitDigest(address(wallet), SPENDER, 1 ether, deadline);

        // The wallet can sign this digest with its own key.
        assertEq(wallet.isValidSignature(digest, OneTimeSigner.sign(ownerSeed, digest)), MAGIC);

        // But permit takes only v, r, s, and no ECDSA key recovers to a contract's address.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NEW_KEY, digest);
        vm.expectRevert(bytes("bad signature"));
        token.permit(address(wallet), SPENDER, 1 ether, deadline, v, r, s);
    }

    // ---------- Mistake 4: losing count of a key ----------

    /// The same one-time key is registered on two chains. Each contract sees one signature.
    /// The key has signed two.
    function test_Mistake4_OneKeyOnTwoChainsSignsTwice() public {
        bytes32 key = OneTimeSigner.keyHash(ownerSeed);
        bytes32 next = OneTimeSigner.keyHash(ownerSeed1);

        vm.chainId(1);
        ClosedDoorWallet onMainnet = new ClosedDoorWallet{value: 1 ether}(verifier, key, bytes32(0));
        bytes memory first = OneTimeSigner.sign(ownerSeed, onMainnet.sendDigest(FRIEND, 1 ether, next));
        onMainnet.send(FRIEND, 1 ether, next, first);

        vm.chainId(10);
        ClosedDoorWallet onRollup = new ClosedDoorWallet{value: 1 ether}(verifier, key, bytes32(0));
        bytes memory second = OneTimeSigner.sign(ownerSeed, onRollup.sendDigest(FRIEND, 1 ether, next));
        onRollup.send(FRIEND, 1 ether, next, second);

        // Both contracts accepted, and both moved to the next key. Neither can know that the
        // same key signed twice. Part 6 shows what a forger can do with two signatures.
        assertTrue(keccak256(first) != keccak256(second));
        assertEq(FRIEND.balance, 2 ether);
    }

    /// What a contract CAN do: make the first signature final. A second use of the key is refused.
    function test_Fix4_ContractRefusesAKeyThatWasAlreadyUsed() public {
        ClosedDoorWallet wallet =
            new ClosedDoorWallet{value: 2 ether}(verifier, OneTimeSigner.keyHash(ownerSeed), bytes32(0));
        bytes32 next = OneTimeSigner.keyHash(ownerSeed1);
        wallet.send(FRIEND, 1 ether, next, OneTimeSigner.sign(ownerSeed, wallet.sendDigest(FRIEND, 1 ether, next)));

        // The wallet software is restored from an old backup and signs with the old key again.
        bytes memory again = OneTimeSigner.sign(ownerSeed, wallet.sendDigest(FRIEND, 1 ether, next));
        vm.expectRevert(bytes("bad signature"));
        wallet.send(FRIEND, 1 ether, next, again);
    }

    // ---------- Mistake 5: yesterday's gas number ----------

    /// 30,000 gas is plenty to check an ECDSA wallet. It is not enough for a hash-based one.
    function test_Mistake5_FixedGasLocksOutTheHashBasedWallet() public {
        SignatureGate gate = new SignatureGate(30_000);
        bytes32 hash = keccak256("order 1");

        EcdsaWallet ecdsaWallet = new EcdsaWallet(vm.addr(NEW_KEY));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NEW_KEY, hash);
        assertTrue(gate.isValid(address(ecdsaWallet), hash, abi.encodePacked(r, s, v)));

        HashWallet hashWallet = new HashWallet(verifier, OneTimeSigner.keyHash(ownerSeed));
        bytes memory signature = OneTimeSigner.sign(ownerSeed, hash);
        assertEq(hashWallet.isValidSignature(hash, signature), MAGIC); // the signature is valid
        assertFalse(gate.isValid(address(hashWallet), hash, signature)); // but the check runs out of gas
    }

    /// The fix: forward enough gas, or do not cap it at all.
    function test_Fix5_EnoughGasLetsTheSameSignatureThrough() public {
        SignatureGate gate = new SignatureGate(300_000);
        bytes32 hash = keccak256("order 1");

        HashWallet hashWallet = new HashWallet(verifier, OneTimeSigner.keyHash(ownerSeed));
        assertTrue(gate.isValid(address(hashWallet), hash, OneTimeSigner.sign(ownerSeed, hash)));
    }
}
