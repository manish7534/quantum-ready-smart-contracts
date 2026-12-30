// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {LegacyVault, LegacyConfig, LegacyToken} from "../../src/part5/Before.sol";
import {ReadyVault, ReadyConfig, ReadyToken} from "../../src/part5/After.sol";

/// Test stand-in for a smart account. Its key is an ordinary key here;
/// a real post-quantum wallet would check a post-quantum signature instead.
contract SmartAccount is IERC1271 {
    address public immutable key;

    constructor(address _key) {
        key = _key;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        address recovered = ecrecover(hash, uint8(signature[64]), bytes32(signature[0:32]), bytes32(signature[32:64]));
        return recovered != address(0) && recovered == key ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// Test stand-in for an account with code that answers no interface,
/// like a keyed account on the default code in the EIP-8141 draft.
contract NoInterface {}

/// Test-only model of two drafts. EIP-8151: ecrecover returns nothing for an account
/// with code, other than an EIP-7702 delegation. EIP-8565: unless that account vouched
/// for this exact signature. Neither is live; this lets the test show the intended behavior.
contract ReadyTokenUnderDrafts is ReadyToken {
    mapping(address => mapping(bytes32 => bool)) public vouched;

    function vouch(bytes32 digest, bytes calldata signature) external {
        vouched[msg.sender][keccak256(abi.encode(digest, signature))] = true;
    }

    function _recover(bytes32 digest, bytes calldata signature) internal view override returns (address a) {
        a = super._recover(digest, signature);
        if (a == address(0) || a.code.length == 0) return a;
        bool isDelegation = a.code.length == 23 && bytes3(a.code) == 0xef0100;
        if (!isDelegation && !vouched[a][keccak256(abi.encode(digest, signature))]) return address(0);
    }
}

contract PatternsTest is Test {
    address alice;
    uint256 aliceKey;
    address newKey;
    uint256 newKeyPk;
    address payable bob = payable(makeAddr("bob"));

    function setUp() public {
        (alice, aliceKey) = makeAddrAndKey("alice");
        (newKey, newKeyPk) = makeAddrAndKey("alice-new-key");
    }

    function _sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    // ---------- Pattern 1: a fixed signer ----------

    function test_P1_Before_ASmartAccountCanNeverSign() public {
        SmartAccount wallet = new SmartAccount(newKey);
        LegacyVault vault = new LegacyVault{value: 1 ether}(address(wallet));

        bytes32 digest = keccak256(abi.encode(block.chainid, address(vault), bob, 1 ether, uint256(0)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(newKeyPk, digest);

        vm.expectRevert("Invalid signature");
        vault.withdraw(bob, 1 ether, v, r, s);
    }

    function test_P1_After_SignerMovesToASmartAccount() public {
        ReadyVault vault = new ReadyVault{value: 2 ether}(alice);
        SmartAccount wallet = new SmartAccount(newKey);

        // The old key approves its replacement.
        vault.rotateSigner(address(wallet), _sig(aliceKey, vault.rotateDigest(address(wallet))));
        assertEq(vault.signer(), address(wallet));

        // The smart account can now sign a withdrawal.
        vault.withdraw(bob, 1 ether, _sig(newKeyPk, vault.withdrawDigest(bob, 1 ether)));
        assertEq(bob.balance, 1 ether);

        // The old key cannot.
        bytes memory oldSig = _sig(aliceKey, vault.withdrawDigest(bob, 1 ether));
        vm.expectRevert("Invalid signature");
        vault.withdraw(bob, 1 ether, oldSig);
    }

    function test_P1_After_OnlyTheCurrentSignerCanRotate() public {
        ReadyVault vault = new ReadyVault(alice);
        (address mallory, uint256 malloryKey) = makeAddrAndKey("mallory");

        bytes memory sig = _sig(malloryKey, vault.rotateDigest(mallory));
        vm.expectRevert("Invalid signature");
        vault.rotateSigner(mallory, sig);
    }

    // ---------- Pattern 2: a fixed owner ----------

    function test_P2_Before_OwnerIsFixedForever() public {
        vm.prank(alice);
        LegacyConfig config = new LegacyConfig();
        assertEq(config.owner(), alice); // and there is no function to change it
    }

    function test_P2_After_OwnershipMovesInTwoSteps() public {
        vm.prank(alice);
        ReadyConfig config = new ReadyConfig();
        SmartAccount wallet = new SmartAccount(newKey);

        vm.prank(alice);
        config.transferOwnership(address(wallet));

        // Nothing changes until the new owner accepts.
        assertEq(config.owner(), alice);
        assertEq(config.pendingOwner(), address(wallet));

        vm.prank(address(wallet));
        config.acceptOwnership();
        assertEq(config.owner(), address(wallet));

        vm.prank(address(wallet));
        config.setFee(30);
        assertEq(config.fee(), 30);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        config.setFee(1);
    }

    // ---------- Pattern 3: permit ----------

    function _permitDigest(ERC20Permit token, address owner, address spender, uint256 value, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 typehash =
            keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
        bytes32 structHash = keccak256(abi.encode(typehash, owner, spender, value, token.nonces(owner), deadline));
        return keccak256(abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash));
    }

    function test_P3_Before_SmartAccountCannotPermit() public {
        LegacyToken token = new LegacyToken();
        SmartAccount wallet = new SmartAccount(newKey);
        uint256 deadline = block.timestamp + 1 hours;

        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(newKeyPk, _permitDigest(token, address(wallet), bob, 100, deadline));

        vm.expectRevert(abi.encodeWithSelector(ERC20Permit.ERC2612InvalidSigner.selector, newKey, address(wallet)));
        token.permit(address(wallet), bob, 100, deadline, v, r, s);
    }

    function test_P3_After_PlainAccountStillWorks() public {
        ReadyToken token = new ReadyToken();
        uint256 deadline = block.timestamp + 1 hours;

        token.permit(alice, bob, 100, deadline, _sig(aliceKey, _permitDigest(token, alice, bob, 100, deadline)));
        assertEq(token.allowance(alice, bob), 100);
    }

    function test_P3_After_SmartAccountCanPermit() public {
        ReadyToken token = new ReadyToken();
        SmartAccount wallet = new SmartAccount(newKey);
        uint256 deadline = block.timestamp + 1 hours;

        bytes memory sig = _sig(newKeyPk, _permitDigest(token, address(wallet), bob, 100, deadline));
        token.permit(address(wallet), bob, 100, deadline, sig);
        assertEq(token.allowance(address(wallet), bob), 100);

        // The same signature cannot be used twice.
        vm.expectRevert();
        token.permit(address(wallet), bob, 100, deadline, sig);
    }

    function test_P3_After_TodayTheFallbackStillAcceptsTheOldKey() public {
        ReadyToken token = new ReadyToken();
        vm.etch(alice, type(NoInterface).runtimeCode); // Alice's account now has code
        uint256 deadline = block.timestamp + 1 hours;

        // Without EIP-8151, ecrecover ignores account code, so the old key passes.
        token.permit(alice, bob, 100, deadline, _sig(aliceKey, _permitDigest(token, alice, bob, 100, deadline)));
        assertEq(token.allowance(alice, bob), 100);
    }

    function test_P3_UnderDrafts_OldKeyRejectedVouchAccepted() public {
        ReadyTokenUnderDrafts token = new ReadyTokenUnderDrafts();
        vm.etch(alice, type(NoInterface).runtimeCode);
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = _permitDigest(token, alice, bob, 100, deadline);
        bytes memory sig = _sig(aliceKey, digest);

        // With EIP-8151 modeled: the old key alone no longer passes.
        vm.expectRevert(abi.encodeWithSelector(ERC20Permit.ERC2612InvalidSigner.selector, address(0), alice));
        token.permit(alice, bob, 100, deadline, sig);

        // With EIP-8565 modeled: the account's own code vouches for this one signature.
        vm.prank(alice);
        token.vouch(digest, sig);
        token.permit(alice, bob, 100, deadline, sig);
        assertEq(token.allowance(alice, bob), 100);
    }
}
