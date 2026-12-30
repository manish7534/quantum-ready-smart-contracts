// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// Pattern 1, before: one ECDSA key, fixed forever.
contract LegacyVault {
    address public immutable signer;
    uint256 public nonce;

    constructor(address _signer) payable {
        signer = _signer;
    }

    function withdraw(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(block.chainid, address(this), to, amount, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == signer, "Invalid signature");
        nonce++;
        (bool ok,) = to.call{value: amount}("");
        require(ok, "Transfer failed");
    }
}

/// Pattern 2, before: the owner can never change.
contract LegacyConfig {
    address public immutable owner;
    uint256 public fee;

    constructor() {
        owner = msg.sender;
    }

    function setFee(uint256 newFee) external {
        require(msg.sender == owner, "Not owner");
        fee = newFee;
    }
}

/// Pattern 3, before: OpenZeppelin's standard ERC-2612 permit, (v, r, s) only.
contract LegacyToken is ERC20, ERC20Permit {
    constructor() ERC20("Legacy", "LGC") ERC20Permit("Legacy") {}
}
