# Quantum readiness sheet

One page for one smart contract project. It follows the six steps of Part 8 of the series **Quantum-Ready Smart Contracts**. Copy this file, fill it in, and keep it next to the code.

**Project:**

**Version or commit:**

**Chains:**

**Date:**

**Filled in by:**

| Step | What we found | Status | What to do, and who does it |
|---|---|:---:|---|
| 1. Keys | | | |
| 2. Signature checks | | | |
| 3. Who is asked | | | |
| 4. Already signed | | | |
| 5. Size and gas | | | |
| 6. Plan and rehearsal | | | |

**Result:** ___ of 6 steps ready.

## Status values

- **READY**: nothing to do.
- **CHANGE**: can be fixed in place, with an upgrade, a setting, a written procedure or a function that already exists.
- **STUCK**: cannot be changed in place. It needs a new deployment and a move of funds or users.
- **OPEN**: not checked yet.

## What to look for in each step

1. **Keys.** Every key that can move funds or change code: owners, proxy admins, guardians, multisig signers, voucher signers, bots, relayers, oracle and bridge signers. For each one: who holds it, and can it be replaced without a new deployment? Ready when no key is fixed forever and every key has a named holder.
2. **Signature checks.** Every place where code accepts a signature: `ecrecover`, `ECDSA.recover`, `permit`, EIP-712 messages, inherited library code, and the code of your backend. Ready when the list is complete.
3. **Who is asked.** For each check: does it ask the account through ERC-1271 before it recovers an address? Can an account with no ECDSA key pass it? Ready when a test shows that a contract account can do everything a plain account can.
4. **Already signed.** Every kind of message that users or keys sign for the project: permits, orders, vouchers, withdrawals. For each one: does it expire, does it have a nonce, can the signer cancel it, and is it bound to one chain and one contract? Ready when every signed message expires or can be cancelled.
5. **Size and gas.** Parameters of the form `v, r, s`, checks such as `signature.length == 65`, fixed gas on a signature check, and database or API fields sized for 65 bytes. Ready when signatures are `bytes` and no gas number is hard-coded.
6. **Plan and rehearsal.** The order of the steps, what cannot change in place, when old signatures are cancelled, who decides and who executes. Then one rehearsal on a fork. Ready when the plan is written and has been run once.

## Commands for steps 1, 2 and 5

They find candidates. They do not replace reading the code.

```bash
# Step 1: keys that the code checks
grep -rnE "immutable|onlyOwner|msg\.sender ==|Ownable|AccessControl|upgradeTo" src/

# Step 2: signature checks
grep -rnE "ecrecover|ECDSA\.|SignatureChecker|isValidSignature|ERC20Permit|bytes32 r, bytes32 s" src/

# Step 5: size and gas assumptions
grep -rnE "bytes32 r, bytes32 s|length [!=]= 65|\{gas:" src/
```

This sheet is a teaching aid. It is not an audit.
