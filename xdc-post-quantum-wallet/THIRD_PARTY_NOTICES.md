# Third-party notices

This repository contains compiled bytecode and data derived from the following MIT-licensed projects.

| Item in this repo | Source | Licence |
| --- | --- | --- |
| `artifacts.json`: `ZKNOX_dilithium65` bytecode | [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), branch `mldsa-65`, commit `a27e119874619b397a0135df9deb34b418aa63d7` | MIT, Copyright (c) 2025 ZKNoxHQ |
| `f1600_helper_runtime.hex` | Same repository, `test/f1600_170.hex`; ZKNox credits the Keccak-f[1600] helper to [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) commit `cca262b` | MIT, Copyright (c) 2026 Fireblocks Ltd. (origin); MIT, Copyright (c) 2025 ZKNoxHQ (the copy we took) |
| `artifacts.json`: SSTORE2 code inside the verifier | [0xsequence/sstore2](https://github.com/0xsequence/sstore2) | MIT |
| `artifacts.json`: `HybridAccount` bytecode | `../HybridAccount.sol` in this repository (rebuild with `build_artifacts.py`) | `SPDX-License-Identifier: MIT` |

The ZKNox ML-DSA-65 verifier is experimental and **unaudited**. Its authors state it must not be used in production.
