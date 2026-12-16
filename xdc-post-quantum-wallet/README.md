# XDC Post-Quantum Wallet: ECDSA + ML-DSA-65 on Apothem

Try a post-quantum wallet on the XDC Apothem testnet (chain ID 51). The wallet releases funds only when a payment
carries **both** a classical ECDSA signature and a post-quantum ML-DSA-65 (FIPS 204) signature over the same payment.

One script deploys everything with disposable keys, then runs a valid withdrawal plus seven attack attempts that must
all fail.

> **Testnet only.** The on-chain ML-DSA-65 verifier
> ([ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), branch `mldsa-65`) is experimental and unaudited.
> Never use these contracts or keys with real funds.

## What gets deployed

| Contract | Purpose |
| --- | --- |
| Keccak-f[1600] helper | Hashing helper for the verifier; checked against a pinned code hash |
| `ZKNOX_dilithium65` | Verifies ML-DSA-65 signatures on-chain |
| `MLDSA65Adapter` | Connects the wallet to the verifier for one registered key; no admin |
| `HybridAccount` | The wallet (`../HybridAccount.sol` in this repository) |

## Requirements

- Linux, macOS, or Windows (PowerShell or WSL)
- Python 3.10 or newer
- About 5 test XDC from the Apothem faucet

## Steps

```bash
git clone https://github.com/RushabhParmar12/xdc-wallet-apothem.git
cd xdc-wallet-apothem/xdc-post-quantum-wallet
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

The script uses `wallet.py` from the repository root for signing.

**Optional dry run** on a simulated chain (no XDC needed, about 2 minutes):

```bash
python apothem_run.py all --local --keys /tmp/dry/keys.json --state /tmp/dry/state.json
```

**1. Create disposable keys**

```bash
python apothem_run.py setup
```

This writes `keys/keys.json` and prints a relayer address in `0x…` and `xdc…` form. Back up `keys/keys.json` to a
second device now; you'll need it for step 5.

**2. Fund the relayer**

Request test XDC for the `xdc…` address from the Apothem faucet.

**3. Deploy**

```bash
python apothem_run.py deploy
```

This sends six transactions: helper, verifier, key registration, adapter, wallet, and a 2 test XDC deposit. Before the
deposit, it checks that the verifier accepts a fresh signature and rejects a wrong one. It then prints the wallet
address.

**4. Run the test cases**

```bash
python apothem_run.py test
```

| # | Case | Expected |
| --- | --- | --- |
| 1 | Valid withdrawal with both signatures | Success |
| 2 | Replay of the same signatures | Revert |
| 3 | ECDSA key alone (ML-DSA signature from another key) | Revert |
| 4 | ML-DSA key alone (ECDSA signature from another key) | Revert |
| 5 | ML-DSA signature missing | Revert |
| 6 | Expired request | Revert |
| 7 | Signature made for another chain (50) | Revert |
| 8 | High-s ECDSA signature (malleability) | Revert |

A reverted case shows `PASS` only if the wallet nonce, the wallet balance and the recipient balance are all unchanged.

**5. Restore on a clean device (optional)**

Copy this folder and `state.json` to a second machine, without the `keys/` folder. Then run:

```bash
python apothem_run.py restore --keys /path/to/backup/keys.json
```

**6. Write the report**

```bash
python apothem_run.py report      # writes results.md with addresses, gas and transaction hashes
```

Open any transaction on [testnet.xdcscan.com](https://testnet.xdcscan.com/).

## Verify a deployment you did not perform

`MLDSA65Adapter` hashes the raw 1,952-byte public key into `pkHash`, but the
verifier it calls uses a 40,320-byte expansion of a key held in two SSTORE2
blobs. Nothing on chain binds the two, so an adapter can advertise one key and
verify against another. Checking the binding on chain would mean redoing the
whole expansion, which is far too expensive, so it has to be checked here.

```bash
python verify_deployment.py <rpc> <adapter address> <raw public key hex>
```

It re-derives the expansion with `expand65.py` and compares it byte for byte
with what the pointers really hold. Exit status is 0 only if the adapter is
genuinely bound to that key. Run it before trusting any deployment, including
one from `apothem_run.py deploy` on a machine that is not yours.

Checking `pkHash` alone is not enough: a mis-bound adapter passes that check
and is caught only by the expansion comparison.

## Verify the Keccak helper blob

`f1600_helper_runtime.hex` is a raw EVM runtime blob that the verifier calls for
every hash and pins by codehash. Nothing else in the repo checks that it is what
its name says.

```bash
python verify_helper.py
```

Three checks, exit status 0 only if all pass:

1. `keccak256(runtime)` equals `_meta.F1600_helper_codehash` in `artifacts.json`.
2. No state, external-call, logging or environment opcodes at any reachable
   instruction boundary, so its result cannot depend on anything but its input
   and it cannot write, call out or self-destruct. Only one `JUMPDEST` byte sits
   inside PUSH data, and the EVM forbids jumping there, so the linear decode is
   the only possible instruction stream.
3. It is run in a local EVM and compared against a from-spec Keccak-f[1600] and
   against `hashlib.shake_256`. Exactly 800 bytes of calldata selects the raw
   permutation (25 lanes, one 64-bit lane right-aligned per 32-byte word); any
   other length is the SHAKE256 sponge. The sponge cases straddle the 136-byte
   rate boundary and include the ML-DSA-65 key and signature sizes.

## Options

| Option | Default |
| --- | --- |
| `--rpc` | `https://erpc.apothem.network` |
| `--deposit` | `2` (test XDC deposited into the wallet) |
| `--amount` | `0.1` (test XDC per withdrawal) |
| `--keys` | `keys/keys.json` |
| `--state` | `state.json` |

## Safety

- Keys are generated on your machine and stay there. Never share `keys/keys.json` or paste it into any website, chat or
  AI tool.
- `state.json` and `results.md` contain only public data (addresses, transaction hashes, gas) and are safe to share.
- Delete `keys/` when you're done.

## Sharing your results

Share your `results.md` and the wallet address with the community so others can check the transactions on the explorer.

## Licence

Third-party bytecode included in `artifacts.json` is listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## The stored ML-DSA-65 key format

The verifier does not read the raw 1,952-byte FIPS 204 key. It needs an expansion of it, and the form matters:

| Part | Form |
|---|---|
| Verifier | ZKNoxHQ/ETHDILITHIUM, branch `mldsa-65`, commit `a27e119874619b397a0135df9deb34b418aa63d7` |
| `A` | NTT form, as FIPS 204 ExpandA gives it |
| `t1` | **NTT(t1 * 2^13)**, not `t1` itself |
| `tr` | SHAKE256(raw key), 64 bytes, in both halves |
| Packing | 8 coefficients of 32 bits per word, two halves of 20,160 bytes |

`expand65.py` makes this form. Other ZKNOX versions use other forms, so check this table before changing the verifier. With a wrong form, every correct signature is rejected. `apothem_run.py deploy` now runs `verify_deployment.py` before it funds anything, and HybridAccountV3 refuses such a key at setup (`test_adapter_v3.py`).

`artifacts.json` holds the compiled `HybridAccount`. After a change to `HybridAccount.sol`, run `python build_artifacts.py`.
