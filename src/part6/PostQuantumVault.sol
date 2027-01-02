// SPDX-License-Identifier: UNLICENSED
// Copyright (c) 2026 Manish Verma. All rights reserved. Review only: see the LICENSE file in this folder.
pragma solidity ^0.8.24;

// Teaching example. NOT production code, and not audited.
//
//   LegacyVault       the baseline: one ECDSA key, checked with ecrecover.
//   AgileVault        the same vault with the signature scheme behind an interface.
//   WotsVerifier      a hash-based, one-time signature check, written to be read.
//   WotsVerifierFast  the same check with the hashing loop in assembly.

// ---------------------------------------------------------------------------
// The baseline
// ---------------------------------------------------------------------------

contract LegacyVault {
    address public immutable signer;
    uint256 public nonce;

    constructor(address signer_) payable {
        require(signer_ != address(0), "zero signer");
        signer = signer_;
    }

    receive() external payable {}

    function withdraw(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(address(this), block.chainid, nonce, to, amount));
        require(ecrecover(digest, v, r, s) == signer, "bad signature");

        nonce++;
        (bool ok,) = to.call{value: amount}("");
        require(ok, "transfer failed");
    }
}

// ---------------------------------------------------------------------------
// The same vault, with a replaceable signature scheme
// ---------------------------------------------------------------------------

/// Any signature scheme can sit behind this interface.
interface ISignatureVerifier {
    /// @param keyHash   commitment to the public key that must have signed
    /// @param digest    the 32-byte message hash
    /// @param signature scheme-specific signature bytes
    function verify(bytes32 keyHash, bytes32 digest, bytes calldata signature) external view returns (bool);
}

contract AgileVault {
    bytes32 private constant WITHDRAW = keccak256("AgileVault.withdraw");
    bytes32 private constant SET_VERIFIER = keccak256("AgileVault.setVerifier");

    ISignatureVerifier public verifier; // the scheme lives outside the vault
    bytes32 public keyHash; // the key is state, so it can change
    uint256 public nonce;

    constructor(ISignatureVerifier verifier_, bytes32 keyHash_) payable {
        require(address(verifier_).code.length > 0, "verifier is not a contract");
        verifier = verifier_;
        keyHash = keyHash_;
    }

    receive() external payable {}

    /// The exact hash a wallet must sign for a withdrawal.
    function withdrawDigest(address to, uint256 amount, bytes32 nextKeyHash) public view returns (bytes32) {
        return keccak256(abi.encode(WITHDRAW, address(this), block.chainid, nonce, to, amount, nextKeyHash));
    }

    /// The exact hash a wallet must sign to change the signature scheme.
    function setVerifierDigest(ISignatureVerifier newVerifier, bytes32 nextKeyHash) public view returns (bytes32) {
        return keccak256(abi.encode(SET_VERIFIER, address(this), block.chainid, nonce, newVerifier, nextKeyHash));
    }

    function withdraw(address payable to, uint256 amount, bytes32 nextKeyHash, bytes calldata signature) external {
        bytes32 digest = withdrawDigest(to, amount, nextKeyHash);
        require(verifier.verify(keyHash, digest, signature), "bad signature");

        nonce++;
        // One-time keys: every signature also names the key that is valid next time.
        keyHash = nextKeyHash;

        (bool ok,) = to.call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// Changing the scheme is approved by the current key, not by a separate admin key.
    /// `nextKeyHash` must be a key commitment for the new scheme.
    function setVerifier(ISignatureVerifier newVerifier, bytes32 nextKeyHash, bytes calldata signature) external {
        require(address(newVerifier).code.length > 0, "verifier is not a contract");
        bytes32 digest = setVerifierDigest(newVerifier, nextKeyHash);
        require(verifier.verify(keyHash, digest, signature), "bad signature");

        nonce++;
        verifier = newVerifier;
        keyHash = nextKeyHash;
    }
}

// ---------------------------------------------------------------------------
// A hash-based verifier: Winternitz one-time signature, base 16
// ---------------------------------------------------------------------------
//
//   - The 256-bit digest is read as 64 hex digits (each 0..15), plus a 3-digit checksum.
//     That makes 67 digits, and the key has one secret value per digit.
//   - Public value i   = the hash applied 15 times to secret i.
//   - Signature part i = the hash applied d times to secret i, where d is digit i.
//   - The verifier hashes each part (15 - d) more times. If all 67 results match the
//     public values, the signature is valid.
//   - The checksum stops a forger from simply hashing a signature part forward.
//
// Each key may sign ONE message. That is why AgileVault changes keyHash on every use.
//
// Simplified for learning: standard schemes (WOTS+ as used in XMSS and LMS) also mix
// a public seed and the position of every hash call into that call.

contract WotsVerifier is ISignatureVerifier {
    uint256 private constant W_MAX = 15; // digits are base 16
    uint256 private constant MSG_DIGITS = 64; // 256 bits = 64 hex digits
    uint256 private constant SUM_DIGITS = 3; // checksum max = 64 * 15 = 960 < 16^3
    uint256 private constant CHAINS = 67; // 64 + 3

    /// Signature = 67 values of 32 bytes each = 2144 bytes.
    /// keyHash   = keccak256 of the 67 public values.
    function verify(bytes32 keyHash, bytes32 digest, bytes calldata signature) external pure returns (bool) {
        if (signature.length != CHAINS * 32) return false;

        bytes32[CHAINS] memory ends;
        uint256 checksum;

        for (uint256 i = 0; i < MSG_DIGITS; i++) {
            uint256 d = (uint256(digest) >> (4 * (MSG_DIGITS - 1 - i))) & 0xf;
            checksum += W_MAX - d;
            ends[i] = _chain(_part(signature, i), W_MAX - d);
        }

        for (uint256 j = 0; j < SUM_DIGITS; j++) {
            uint256 d = (checksum >> (4 * (SUM_DIGITS - 1 - j))) & 0xf;
            ends[MSG_DIGITS + j] = _chain(_part(signature, MSG_DIGITS + j), W_MAX - d);
        }

        return keccak256(abi.encodePacked(ends)) == keyHash;
    }

    function _part(bytes calldata signature, uint256 i) private pure returns (bytes32) {
        return bytes32(signature[i * 32:(i + 1) * 32]);
    }

    function _chain(bytes32 x, uint256 steps) private pure returns (bytes32) {
        for (uint256 k = 0; k < steps; k++) {
            x = keccak256(abi.encodePacked(x));
        }
        return x;
    }
}

/// The same check as WotsVerifier. Only the way it is written changes.
contract WotsVerifierFast is ISignatureVerifier {
    function verify(bytes32 keyHash, bytes32 digest, bytes calldata signature) external pure returns (bool ok) {
        if (signature.length != 2144) return false;

        assembly ("memory-safe") {
            // Copy the 67 signature parts into memory once, 32 bytes each.
            let ptr := mload(0x40)
            calldatacopy(ptr, signature.offset, 2144)

            let checksum := 0
            for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(mul(4, sub(63, i)), digest), 0xf) // message digit i
                    checksum := add(checksum, sub(15, d))
                }
                default {
                    d := and(shr(mul(4, sub(66, i)), checksum), 0xf) // checksum digit
                }

                // Hash part i another (15 - d) times, in place.
                let slot := add(ptr, mul(i, 32))
                for {} lt(d, 15) { d := add(d, 1) } { mstore(slot, keccak256(slot, 32)) }
            }

            // The 67 results, hashed together, must equal the key commitment.
            ok := eq(keccak256(ptr, 2144), keyHash)
        }
    }
}
