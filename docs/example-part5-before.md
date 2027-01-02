# Example: the "before" contracts of Part 5

A filled-in [readiness sheet](readiness-sheet.md) for [`src/part5/Before.sol`](../src/part5/Before.sol), treated as one small project: a vault, a config contract and a token.

**Project:** Part 5 "before" contracts (`LegacyVault`, `LegacyConfig`, `LegacyToken`)

**Version or commit:** this repository

**Chains:** none, local tests only

**Date:** 2 January 2027

**Filled in by:** Manish Verma

| Step | What we found | Status | What to do, and who does it |
|---|---|:---:|---|
| 1. Keys | Two keys: the vault's `signer` and the config's `owner`. Both are single ECDSA keys and both are `immutable`. | STUCK | Deploy new contracts with a replaceable signer and two-step ownership, then move the funds. |
| 2. Signature checks | Two places. `ecrecover` in `LegacyVault.withdraw` (line 18), and the `permit` that `LegacyToken` inherits from `ERC20Permit`. No backend code in this example. | READY | Nothing. The list is complete. |
| 3. Who is asked | Neither check asks the account. A contract account can never sign for the vault (`test_P1_Before_ASmartAccountCanNeverSign`) and cannot use `permit` (`test_P3_Before_SmartAccountCannotPermit`). | STUCK | New vault and new token entry point that ask the account first. Token holders can still use `approve` in the meantime. |
| 4. Already signed | Vault withdrawals have a nonce, the chain ID and the contract address, but no deadline and no cancel function. Permits have a deadline and a nonce, but no cancel function. | CHANGE | Write the procedure: a signer cancels by using up the nonce with another signed message. |
| 5. Size and gas | `withdraw` and `permit` take `v, r, s`, so a signature is exactly 65 bytes. No fixed gas was found. | STUCK | New entry points that take `bytes`. |
| 6. Plan and rehearsal | No plan. Nothing is upgradeable, so every fix is a new deployment. | OPEN | Write the plan and run it once on a fork. |

**Result:** 1 of 6 steps ready.

The commands from the sheet give this output on `src/part5/Before.sol`:

```text
# Step 1
9:    address public immutable signer;
28:    address public immutable owner;
36:        require(msg.sender == owner, "Not owner");

# Step 2
5:import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
16:    function withdraw(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
18:        address recovered = ecrecover(digest, v, r, s);
42:contract LegacyToken is ERC20, ERC20Permit {
43:    constructor() ERC20("Legacy", "LGC") ERC20Permit("Legacy") {}

# Step 5
16:    function withdraw(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
```
