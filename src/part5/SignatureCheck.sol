// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/// One signature check for all three "after" patterns.
abstract contract SignatureCheck {
    function _isValidSignature(address signer, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        // 1. An account with code answers for itself (ERC-1271).
        //    A Safe, a passkey wallet or a post-quantum smart account all work here.
        if (signer.code.length > 0 && SignatureChecker.isValidERC1271SignatureNow(signer, digest, signature)) {
            return true;
        }

        // 2. Everyone else goes through ecrecover: ordinary accounts, and accounts with code
        //    that cannot answer ERC-1271. Under the EIP-8151 draft, ecrecover returns nothing
        //    for a migrated account unless it vouched for this signature (EIP-8565 draft).
        return _recover(digest, signature) == signer;
    }

    function _recover(bytes32 digest, bytes calldata signature) internal view virtual returns (address) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        return err == ECDSA.RecoverError.NoError ? recovered : address(0);
    }
}
