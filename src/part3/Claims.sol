// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// Before: the signature check only understands ECDSA.
contract LegacyClaim {
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public claimed;

    function digestFor(address owner, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), owner, amount, nonces[owner]));
    }

    function claim(address owner, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        address recovered = ecrecover(digestFor(owner, amount), v, r, s);
        require(recovered != address(0) && recovered == owner, "Invalid signature");
        nonces[owner]++;
        claimed[owner] += amount;
    }
}

/// After: an account that has code decides for itself what a valid signature is.
contract ReadyClaim {
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public claimed;

    function digestFor(address owner, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), owner, amount, nonces[owner]));
    }

    function claim(address owner, uint256 amount, bytes calldata signature) external {
        require(_isValidSignature(owner, digestFor(owner, amount), signature), "Invalid signature");
        nonces[owner]++;
        claimed[owner] += amount;
    }

    function _isValidSignature(address signer, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        // The account has code: ask the account. Do not try ECDSA first.
        if (signer.code.length > 0) {
            (bool ok, bytes memory result) =
                signer.staticcall(abi.encodeCall(IERC1271.isValidSignature, (digest, signature)));
            return ok && result.length == 32
                && abi.decode(result, (bytes32)) == bytes32(IERC1271.isValidSignature.selector);
        }

        // The account has no code: the usual ECDSA check.
        if (signature.length != 65) return false;
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == signer;
    }
}

/// Test stand-in for a migrated account. `newSigner` is an ordinary key here.
/// In a real wallet, this check would be a post-quantum verifier.
contract MigratedWallet is IERC1271 {
    address public immutable newSigner;

    constructor(address _newSigner) {
        newSigner = _newSigner;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        address recovered = ecrecover(hash, v, r, s);
        if (recovered != address(0) && recovered == newSigner) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}
