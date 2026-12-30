// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {SignatureCheck} from "./SignatureCheck.sol";

/// Pattern 1, after: the signer can be any kind of account, and it can move.
contract ReadyVault is SignatureCheck {
    address public signer;
    uint256 public nonce;

    event SignerRotated(address indexed oldSigner, address indexed newSigner);

    constructor(address _signer) payable {
        signer = _signer;
    }

    function withdrawDigest(address to, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), "withdraw", to, amount, nonce));
    }

    function rotateDigest(address newSigner) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), "rotate", newSigner, nonce));
    }

    function withdraw(address payable to, uint256 amount, bytes calldata signature) external {
        require(_isValidSignature(signer, withdrawDigest(to, amount), signature), "Invalid signature");
        nonce++;
        (bool ok,) = to.call{value: amount}("");
        require(ok, "Transfer failed");
    }

    /// The current signer approves its own replacement.
    function rotateSigner(address newSigner, bytes calldata signature) external {
        require(newSigner != address(0), "Zero signer");
        require(_isValidSignature(signer, rotateDigest(newSigner), signature), "Invalid signature");
        emit SignerRotated(signer, newSigner);
        signer = newSigner;
        nonce++; // signatures made for the old signer stop working
    }
}

/// Pattern 2, after: ownership moves in two steps, and the new owner must accept.
contract ReadyConfig is Ownable2Step {
    uint256 public fee;

    constructor() Ownable(msg.sender) {}

    function setFee(uint256 newFee) external onlyOwner {
        fee = newFee;
    }
}

/// Pattern 3, after: the old permit stays, and a second permit takes any signature (ERC-7597 style).
contract ReadyToken is ERC20, ERC20Permit, SignatureCheck {
    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    constructor() ERC20("Ready", "RDY") ERC20Permit("Ready") {}

    function permit(address owner, address spender, uint256 value, uint256 deadline, bytes calldata signature)
        external
    {
        if (block.timestamp > deadline) revert ERC2612ExpiredSignature(deadline);
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, _useNonce(owner), deadline));
        if (!_isValidSignature(owner, _hashTypedDataV4(structHash), signature)) {
            revert ERC2612InvalidSigner(address(0), owner);
        }
        _approve(owner, spender, value);
    }
}
