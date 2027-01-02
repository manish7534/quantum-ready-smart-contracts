# Example: the "after" contracts of Part 5

A filled-in [readiness sheet](readiness-sheet.md) for [`src/part5/After.sol`](../src/part5/After.sol) and [`src/part5/SignatureCheck.sol`](../src/part5/SignatureCheck.sol).

**Project:** Part 5 "after" contracts (`ReadyVault`, `ReadyConfig`, `ReadyToken`)

**Version or commit:** this repository

**Chains:** none, local tests only

**Date:** 2 January 2027

**Filled in by:** Manish Verma

| Step | What we found | Status | What to do, and who does it |
|---|---|:---:|---|
| 1. Keys | The vault's signer is replaced with `rotateSigner`, approved by the current signer. The config's owner moves in two steps (`Ownable2Step`). Both can be contract accounts. | READY | Nothing in the code. The keys themselves are still ECDSA until accounts can migrate. |
| 2. Signature checks | Three calls to `_isValidSignature`, one helper that asks ERC-1271 first and then recovers, and the `v, r, s` permit that `ReadyToken` still inherits. | READY | Nothing. The list is complete. |
| 3. Who is asked | All three new paths ask the account first (`test_P1_After_SignerMovesToASmartAccount`, `test_P3_After_SmartAccountCanPermit`). | READY | Nothing. |
| 4. Already signed | Rotating the signer moves the nonce, so older vault signatures stop working. Permits still have no cancel function. Today the fallback still accepts the old key of an account with code (`test_P3_After_TodayTheFallbackStillAcceptsTheOldKey`). | CHANGE | Write the procedure: an owner cancels a permit by using up the nonce. Follow the EIP-8151 draft, which would close the fallback case. |
| 5. Size and gas | Signatures are `bytes`. No fixed gas. | READY | Nothing. |
| 6. Plan and rehearsal | Not written yet. | OPEN | Write the plan and run it once on a fork. |

**Result:** 4 of 6 steps ready.

The better code did not finish the job. Step 4 found something that Part 5 did not cover, and step 6 is never done by code.
