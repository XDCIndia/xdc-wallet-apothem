"""Wallet addresses that are known before the wallet exists.

A HybridAccountV3 created by HybridDeployer.deployWithProof lives at
    CREATE2(deployer, salt(chain, owner, signers, index), keccak(init_code(...)))
where init_code carries an EMPTY setup proof (v == 0): the proof is handed over while the
wallet is created. So the address depends on the keys, the verifiers, the delay, the
EntryPoint, the chain and an index, and on nothing random. The same 24 backup words and
index give the same keys (wallet_backup.keyset) and so the same address, on any machine.

It also depends on every byte of the wallet's compiled code: keep the code version with
the backup (the app stores it as `codeHash`).

app/src/address.ts is the same computation in TypeScript; fixtures/address-vectors.json
holds vectors that both sides are tested against.

xOne note (xOneRS e43e5b7b, spec/execution/pq-tx.md and docs/pq/proposals/accounts-wallets.md,
decision of 7 Dec 2026): xOne derives NO address from a post-quantum key. A PQ key is
registered under an existing secp256k1 address in the registry at 0x...5050, and the
account keeps that address. `xone_registry` gives the slots that registration would write.
"""
from eth_abi import encode
from eth_utils import keccak, to_checksum_address

SALT_DOMAIN = keccak(b"XDC-HybridAccount-v3-salt")
SIGNERS = "(address,bytes32)[]"
SIGS = "(uint8,bytes32,bytes32,(bytes,bytes)[])"
EMPTY_PROOF = (0, b"\0" * 32, b"\0" * 32, [])


def salt(chain_id, owner, signers, index=0):
    return keccak(encode(["bytes32", "uint256", "address", SIGNERS, "uint256"],
                         [SALT_DOMAIN, chain_id, owner, signers, index]))


def init_code(bytecode, owner, signers, delay, entry_point):
    """Creation code with the empty proof: the same bytes every time for the same keys."""
    return bytes(bytecode) + encode(["address", SIGNERS, "uint256", "address", SIGS],
                                    [owner, signers, delay, entry_point, EMPTY_PROOF])


def create2(deployer, salt_, init):
    d = bytes.fromhex(deployer[2:]) if isinstance(deployer, str) else bytes(deployer)
    return to_checksum_address(keccak(b"\xff" + d + salt_ + keccak(init))[12:])


def wallet_address(bytecode, deployer, chain_id, owner, signers, delay, entry_point, index=0):
    return create2(deployer, salt(chain_id, owner, signers, index),
                   init_code(bytecode, owner, signers, delay, entry_point))


def xdc_form(address):
    """XDC's way to write an address: 'xdc' instead of '0x', same checksum letters."""
    return "xdc" + to_checksum_address(address)[2:]


# ---------------------------------------------------------------- xOne PQ registry (info only)
XONE_PQ_REGISTRY = "0x0000000000000000000000000000000000005050"
MODE_HYBRID = 1


def _word(a, b):  # pq_tx.rs word(): keccak256(a || b)
    return keccak(a + b.to_bytes(32, "big"))


def xone_registry(account, pq_alg, key):
    """What a type 0x50 mode 0 registration of `key` for `account` writes (pq_tx.rs
    registry_writes): {slot: 32-byte value}. The account address does not change."""
    acc = bytes.fromhex(account[2:]).rjust(32, b"\0")
    entry = _word(acc, 0)
    owner = _word(keccak(key), 2)
    base = int.from_bytes(_word(acc, 1), "big")
    out = {entry: ((pq_alg << 8) | MODE_HYBRID).to_bytes(32, "big"), owner: acc}
    for i in range(0, len(key), 32):
        out[((base + i // 32) % 2**256).to_bytes(32, "big")] = key[i:i + 32].ljust(32, b"\0")
    return out
