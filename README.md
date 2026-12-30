<p align="center">
  <img src="assets/banner.png" alt="Quantum-Ready Smart Contracts" width="100%">
</p>

<p align="center">
  <a href="https://github.com/manish7534/quantum-ready-smart-contracts/actions/workflows/test.yml"><img src="https://github.com/manish7534/quantum-ready-smart-contracts/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/Solidity-%5E0.8.24-363636?logo=solidity" alt="Solidity ^0.8.24">
  <img src="https://img.shields.io/badge/built%20with-Foundry-orange" alt="Built with Foundry">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

# Quantum-Ready Smart Contracts

Code for the article series **Quantum-Ready Smart Contracts** by [Manish Verma](https://github.com/manish7534).

The series is about one question: what do smart contract developers have to change before Ethereum accounts move to post-quantum signatures? Every part comes with small Solidity contracts and Foundry tests that you can run yourself.

> [!WARNING]
> These are reference patterns for learning. They are **not audited**. Do not use them in production.

## Contents

| Part | Topic | Code | Tests |
|:---:|---|---|:---:|
| 7 | Five ways a post-quantum migration goes wrong | [`src/part7`](src/part7) · [`test/part7`](test/part7) | 10 |

Code for the earlier parts will be added later.

## Quick start

You need [Foundry](https://getfoundry.sh).

```bash
git clone https://github.com/manish7534/quantum-ready-smart-contracts
cd quantum-ready-smart-contracts
forge install foundry-rs/forge-std
forge test
```

All tests pass with Foundry 1.5.1 and Solidity 0.8.28. The optimizer is on (200 runs) in `foundry.toml`.

## Part 7: five ways a migration goes wrong

Each mistake has a test that shows it happening. Most have a second test that shows the fix.

| # | Mistake | What goes wrong | Tests |
|:---:|---|---|---|
| 1 | **The side door** | The main key is post-quantum, but a recovery key is still ECDSA. One guardian signature takes over the wallet. | `test_Mistake1_GuardianKeyOpensTheSideDoor`<br>`test_Fix1_RecoveryUsesTheSameKindOfKey` |
| 2 | **Old signatures** | A permit signed long ago still works after the owner moved to a new key. Where account code is ignored, the old key can even sign new ones. | `test_Mistake2_OldPermitOutlivesTheMigration`<br>`test_Fix2_InvalidateKillsEverythingSignedBefore`<br>`test_Mistake2_OldKeyStillSignsWhereAccountCodeIsIgnored` |
| 3 | **The lock-out** | A function that takes only `v, r, s` can never be used by an account with no ECDSA key. | `test_Mistake3_EcdsaOnlyPermitLocksOutTheNewWallet` |
| 4 | **A lost key count** | One one-time key registered on two chains signs twice, and no contract can know. | `test_Mistake4_OneKeyOnTwoChainsSignsTwice`<br>`test_Fix4_ContractRefusesAKeyThatWasAlreadyUsed` |
| 5 | **Yesterday's gas number** | A fixed 30,000 gas is enough to check an ECDSA wallet (4,320 gas) but not a hash-based one (63,585 gas). | `test_Mistake5_FixedGasLocksOutTheHashBasedWallet`<br>`test_Fix5_EnoughGasLetsTheSameSignatureThrough` |

Run one test with its trace:

```bash
forge test --match-test test_Mistake1 -vvv
```

The post-quantum key in these examples is a Winternitz one-time signature, the simplest hash-based scheme. It is simplified for learning. Standard schemes also mix a public seed and the position of every hash call into that call.

## Project layout

```text
src/part7/FiveMistakes.sol      contracts, one small example per mistake
test/part7/FiveMistakes.t.sol   10 Foundry tests
foundry.toml                    optimizer on, 200 runs
```

## The series

The articles are published on Medium, Dev.to and Hashnode ([manish-web3.hashnode.dev](https://manish-web3.hashnode.dev)).

## License

[MIT](LICENSE)
