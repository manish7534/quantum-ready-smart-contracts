<p align="center">
  <img src="assets/banner.png" alt="Quantum-Ready Smart Contracts" width="100%">
</p>

<p align="center">
  <a href="https://github.com/manish7534/quantum-ready-smart-contracts/actions/workflows/test.yml"><img src="https://github.com/manish7534/quantum-ready-smart-contracts/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/Solidity-%5E0.8.24-363636?logo=solidity" alt="Solidity ^0.8.24">
  <img src="https://img.shields.io/badge/built%20with-Foundry-orange" alt="Built with Foundry">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20%C2%B7%20Part%206%20review--only-blue" alt="MIT license, Part 6 review-only"></a>
</p>

# Quantum-Ready Smart Contracts

Code for the article series **Quantum-Ready Smart Contracts** by [Manish Verma](https://github.com/manish7534).

The series is about one question: what do smart contract developers have to change before Ethereum accounts move to post-quantum signatures? Every part with code comes with small Solidity contracts and Foundry tests that you can run yourself.

> [!WARNING]
> These are reference patterns for learning. They are **not audited**. Do not use them in production.

## Contents

| Part | Article | Code | Tests |
|:---:|---|---|:---:|
| 2 | Your Address Is Not Your Public Key | [`test/part2`](test/part2) | 2 |
| 3 | What Ethereum's Upgrade Will Fix, and What It Leaves to You | [`src/part3`](src/part3) · [`test/part3`](test/part3) | 5 |
| 4 | Passkeys Are Not Quantum-Safe Either | [`test/part4`](test/part4) | 3 |
| 5 | Before and After: Three Contract Patterns Made Quantum-Ready | [`src/part5`](src/part5) · [`test/part5`](test/part5) | 10 |
| 6 | A Post-Quantum Signature Check in Solidity: What It Actually Costs | [`src/part6`](src/part6) · [`test/part6`](test/part6) | 14 |
| 7 | Five Ways a Post-Quantum Migration Goes Wrong | [`src/part7`](src/part7) · [`test/part7`](test/part7) | 10 |
| 8 | How to Check a Project's Quantum Readiness in Six Steps | [`docs/readiness-sheet.md`](docs/readiness-sheet.md) | |

Part 1 is an introduction and has no code.

## Quick start

You need [Foundry](https://getfoundry.sh).

```bash
git clone https://github.com/manish7534/quantum-ready-smart-contracts
cd quantum-ready-smart-contracts
forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts@v5.7.0
forge test
```

All 44 tests pass with Foundry 1.5.1 and Solidity 0.8.28. The optimizer is on (200 runs) in `foundry.toml`.

Run the tests of one part:

```bash
forge test --match-path "test/part7/*"
```

## Notes on single parts

- **Part 4** uses the P-256 precompile at `0x100`, which exists from the Osaka upgrade on. Its test file sets that EVM version itself.
- **Part 5** uses OpenZeppelin Contracts 5.7.0.
- **Part 6** measures gas. To reproduce the numbers from the article:

  ```bash
  forge test --gas-report --isolate --match-test test_Cost_Legacy
  forge test --gas-report --isolate --match-test test_Cost_Readable
  forge test --gas-report --isolate --match-test test_Cost_Fast
  ```

- All parts live in one project here, so the import paths differ from the ones printed in the articles. The Part 6 files also carry a different license header. Nothing else is changed.
- The drafts that the articles discuss keep moving. Each article says on which date its facts were checked.

## Part 7: five ways a migration goes wrong

Each mistake has a test that shows it happening. Most have a second test that shows the fix.

| # | Mistake | What goes wrong | Tests |
|:---:|---|---|---|
| 1 | **The side door** | The main key is post-quantum, but a recovery key is still ECDSA. One guardian signature takes over the wallet. | `test_Mistake1_GuardianKeyOpensTheSideDoor`<br>`test_Fix1_RecoveryUsesTheSameKindOfKey` |
| 2 | **Old signatures** | A permit signed long ago still works after the owner moved to a new key. Where account code is ignored, the old key can even sign new ones. | `test_Mistake2_OldPermitOutlivesTheMigration`<br>`test_Fix2_InvalidateKillsEverythingSignedBefore`<br>`test_Mistake2_OldKeyStillSignsWhereAccountCodeIsIgnored` |
| 3 | **The lock-out** | A function that takes only `v, r, s` can never be used by an account with no ECDSA key. | `test_Mistake3_EcdsaOnlyPermitLocksOutTheNewWallet` |
| 4 | **A lost key count** | One one-time key registered on two chains signs twice, and no contract can know. | `test_Mistake4_OneKeyOnTwoChainsSignsTwice`<br>`test_Fix4_ContractRefusesAKeyThatWasAlreadyUsed` |
| 5 | **Yesterday's gas number** | A fixed 30,000 gas is enough to check an ECDSA wallet (4,320 gas) but not a hash-based one (63,585 gas). | `test_Mistake5_FixedGasLocksOutTheHashBasedWallet`<br>`test_Fix5_EnoughGasLetsTheSameSignatureThrough` |

The post-quantum key in Parts 6 and 7 is a Winternitz one-time signature, the simplest hash-based scheme. It is simplified for learning. Standard schemes also mix a public seed and the position of every hash call into that call.

## Part 8: the readiness sheet

Part 8 is a six-step check that fits on one page.

- [The empty sheet](docs/readiness-sheet.md), to copy and fill in for your own project
- [Example: the Part 5 "before" contracts](docs/example-part5-before.md), 1 of 6 steps ready
- [Example: the Part 5 "after" contracts](docs/example-part5-after.md), 4 of 6 steps ready

## Project layout

```text
src/partN/     contracts for Part N
test/partN/    Foundry tests for Part N
docs/          the readiness sheet of Part 8 and two filled-in examples
foundry.toml   optimizer on (200 runs), remappings
```

## The series

The articles are published on Medium, Dev.to and Hashnode ([manish-web3.hashnode.dev](https://manish-web3.hashnode.dev)).

## License

Everything except Part 6 is under the [MIT license](LICENSE).

The code of Part 6 (`src/part6` and `test/part6`) is under a separate [review-only license](src/part6/LICENSE). You may read it and run it to review, audit or study it. You may not use it in a product or deployment, or copy, modify or redistribute it, without written permission.
