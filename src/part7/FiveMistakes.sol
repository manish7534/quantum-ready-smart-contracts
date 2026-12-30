// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Quantum-Ready Smart Contracts, Part 7: Five ways a post-quantum migration goes wrong.
//
// Teaching examples. NOT production code, and not audited.
// Every contract here is as small as it can be while still showing one mistake.

interface ISignatureVerifier {
    function verify(bytes32 keyHash, bytes32 digest, bytes calldata signature) external view returns (bool);
}

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

// ---------------------------------------------------------------------------
// The post-quantum key used in these examples
// ---------------------------------------------------------------------------

/// A hash-based one-time signature check (Winternitz, base 16). Part 6 explains it.
/// The signature is 67 values of 32 bytes each, 2144 bytes. One key may sign ONE message.
contract HashVerifier is ISignatureVerifier {
    function verify(bytes32 keyHash, bytes32 digest, bytes calldata signature) external pure returns (bool ok) {
        if (signature.length != 2144) return false;

        assembly ("memory-safe") {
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

            ok := eq(keccak256(ptr, 2144), keyHash)
        }
    }
}

/// A small wallet whose main key is hash-based. Every signature names the next key.
abstract contract HashKeyWallet {
    bytes32 private constant SEND = keccak256("HashKeyWallet.send");

    ISignatureVerifier public immutable verifier;
    bytes32 public keyHash;
    uint256 public nonce;

    constructor(ISignatureVerifier verifier_, bytes32 keyHash_) payable {
        verifier = verifier_;
        keyHash = keyHash_;
    }

    function sendDigest(address to, uint256 amount, bytes32 nextKeyHash) public view returns (bytes32) {
        return keccak256(abi.encode(SEND, address(this), block.chainid, nonce, to, amount, nextKeyHash));
    }

    function send(address payable to, uint256 amount, bytes32 nextKeyHash, bytes calldata signature) external {
        require(verifier.verify(keyHash, sendDigest(to, amount, nextKeyHash), signature), "bad signature");
        nonce++;
        keyHash = nextKeyHash;

        (bool ok,) = to.call{value: amount}("");
        require(ok, "transfer failed");
    }
}

// ---------------------------------------------------------------------------
// Mistake 1: the side door
// ---------------------------------------------------------------------------

/// The main key is post-quantum. The recovery key is still ECDSA.
contract SideDoorWallet is HashKeyWallet {
    bytes32 private constant RECOVER = keccak256("SideDoorWallet.recover");

    address public immutable guardian;

    constructor(ISignatureVerifier verifier_, bytes32 keyHash_, address guardian_)
        payable
        HashKeyWallet(verifier_, keyHash_)
    {
        require(guardian_ != address(0), "zero guardian");
        guardian = guardian_;
    }

    function recoverDigest(bytes32 newKeyHash) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER, address(this), block.chainid, nonce, newKeyHash));
    }

    /// Recovery replaces the main key, and one ECDSA signature is enough for it.
    function recover(bytes32 newKeyHash, uint8 v, bytes32 r, bytes32 s) external {
        require(ecrecover(recoverDigest(newKeyHash), v, r, s) == guardian, "not the guardian");
        nonce++;
        keyHash = newKeyHash;
    }
}

/// The fix: recovery is checked with the same kind of key as everything else.
contract ClosedDoorWallet is HashKeyWallet {
    bytes32 private constant RECOVER = keccak256("ClosedDoorWallet.recover");

    bytes32 public guardianKeyHash;

    constructor(ISignatureVerifier verifier_, bytes32 keyHash_, bytes32 guardianKeyHash_)
        payable
        HashKeyWallet(verifier_, keyHash_)
    {
        guardianKeyHash = guardianKeyHash_;
    }

    function recoverDigest(bytes32 newKeyHash, bytes32 nextGuardianKeyHash) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER, address(this), block.chainid, nonce, newKeyHash, nextGuardianKeyHash));
    }

    function recover(bytes32 newKeyHash, bytes32 nextGuardianKeyHash, bytes calldata signature) external {
        bytes32 digest = recoverDigest(newKeyHash, nextGuardianKeyHash);
        require(verifier.verify(guardianKeyHash, digest, signature), "not the guardian");
        nonce++;
        keyHash = newKeyHash;
        guardianKeyHash = nextGuardianKeyHash;
    }
}

// ---------------------------------------------------------------------------
// Mistakes 2 and 3: signatures that are checked without asking the account
// ---------------------------------------------------------------------------

/// The ERC-2612 idea reduced to its minimum: an allowance granted by an ECDSA signature.
contract SignedAllowance {
    mapping(address => uint256) public nonces;
    mapping(address => mapping(address => uint256)) public allowance;

    function permitDigest(address owner, address spender, uint256 value, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(address(this), block.chainid, owner, spender, value, nonces[owner], deadline));
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        require(block.timestamp <= deadline, "expired");
        address signer = ecrecover(permitDigest(owner, spender, value, deadline), v, r, s);
        require(signer != address(0) && signer == owner, "bad signature");

        nonces[owner]++;
        allowance[owner][spender] = value;
    }

    /// The fix for old signatures: one call cancels everything the caller has signed so far.
    function invalidateSignatures() external {
        nonces[msg.sender]++;
    }
}

// ---------------------------------------------------------------------------
// Mistake 5: yesterday's gas number
// ---------------------------------------------------------------------------

/// A smart wallet that signs with an ECDSA key.
contract EcdsaWallet is IERC1271 {
    address public immutable owner;

    constructor(address owner_) {
        require(owner_ != address(0), "zero owner");
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        address signer = ecrecover(hash, uint8(signature[64]), bytes32(signature[0:32]), bytes32(signature[32:64]));
        return signer == owner ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// A smart wallet that signs with a hash-based key.
/// (A one-time key can approve only one hash. A real wallet would use a many-time scheme.)
contract HashWallet is IERC1271 {
    ISignatureVerifier public immutable verifier;
    bytes32 public immutable keyHash;

    constructor(ISignatureVerifier verifier_, bytes32 keyHash_) {
        verifier = verifier_;
        keyHash = keyHash_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return verifier.verify(keyHash, hash, signature) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// An app that asks wallets through ERC-1271, but forwards a fixed amount of gas.
contract SignatureGate {
    uint256 public immutable checkGas;

    constructor(uint256 checkGas_) {
        checkGas = checkGas_;
    }

    function isValid(address wallet, bytes32 hash, bytes calldata signature) external view returns (bool) {
        (bool ok, bytes memory out) =
            wallet.staticcall{gas: checkGas}(abi.encodeCall(IERC1271.isValidSignature, (hash, signature)));
        // The answer is one 32-byte word, and the magic value is its first 4 bytes.
        // forge-lint: disable-next-line(unsafe-typecast)
        return ok && out.length == 32 && bytes4(out) == IERC1271.isValidSignature.selector;
    }
}
