"""Acceptance test for the Keccak-f[1600] / SHAKE256 helper bytecode.

The repo ships `f1600_helper_runtime.hex`, a raw EVM runtime blob that the ZKNox
verifier calls for every hash and pins by codehash.  Nothing in the repo checks
that the blob is what its name says, so this script does, three ways:

  1. codehash  -- keccak256(runtime) equals artifacts.json _meta.F1600_helper_codehash
  2. static    -- the blob contains no state, external-call, logging or
                  environment opcodes at any reachable instruction boundary
  3. behaviour -- run it in a local EVM and compare against a from-spec
                  Keccak-f[1600] and against hashlib.shake_256

Exit status is 0 only if every check passes.

    python verify_helper.py [--artifacts artifacts.json] [--runtime f1600_helper_runtime.hex]

Requires: web3, eth-tester[py-evm], pycryptodome (see requirements.txt).
"""
import argparse
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- opcode table
OPCODES = {}
for _i in range(256):
    OPCODES[_i] = f"UNDEF_{_i:02x}"
OPCODES.update({
    0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x05: "SDIV",
    0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD", 0x0A: "EXP",
    0x0B: "SIGNEXTEND", 0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x13: "SGT", 0x14: "EQ",
    0x15: "ISZERO", 0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT", 0x1A: "BYTE",
    0x1B: "SHL", 0x1C: "SHR", 0x1D: "SAR", 0x20: "KECCAK256", 0x30: "ADDRESS",
    0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE",
    0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x38: "CODESIZE",
    0x39: "CODECOPY", 0x3A: "GASPRICE", 0x3B: "EXTCODESIZE", 0x3C: "EXTCODECOPY",
    0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY", 0x3F: "EXTCODEHASH",
    0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
    0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID", 0x47: "SELFBALANCE",
    0x48: "BASEFEE", 0x49: "BLOBHASH", 0x4A: "BLOBBASEFEE", 0x50: "POP", 0x51: "MLOAD",
    0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD", 0x55: "SSTORE", 0x56: "JUMP",
    0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5A: "GAS", 0x5B: "JUMPDEST",
    0x5C: "TLOAD", 0x5D: "TSTORE", 0x5E: "MCOPY", 0x5F: "PUSH0", 0xF0: "CREATE",
    0xF1: "CALL", 0xF2: "CALLCODE", 0xF3: "RETURN", 0xF4: "DELEGATECALL",
    0xF5: "CREATE2", 0xFA: "STATICCALL", 0xFD: "REVERT", 0xFE: "INVALID",
    0xFF: "SELFDESTRUCT",
})
for _i in range(1, 33):
    OPCODES[0x5F + _i] = f"PUSH{_i}"
for _i in range(1, 17):
    OPCODES[0x7F + _i] = f"DUP{_i}"
for _i in range(1, 17):
    OPCODES[0x8F + _i] = f"SWAP{_i}"
for _i in range(5):
    OPCODES[0xA0 + _i] = f"LOG{_i}"

# Opcodes a pure hash helper has no business containing.  Reading state or the
# environment would let its result depend on something other than its input;
# the rest would let it write, call out or disappear.
FORBIDDEN = {
    "SSTORE", "SLOAD", "TSTORE", "TLOAD", "CALL", "CALLCODE", "DELEGATECALL",
    "STATICCALL", "CREATE", "CREATE2", "SELFDESTRUCT", "EXTCODECOPY", "EXTCODESIZE",
    "EXTCODEHASH", "BALANCE", "ORIGIN", "CALLER", "CALLVALUE", "GASPRICE", "COINBASE",
    "TIMESTAMP", "NUMBER", "PREVRANDAO", "CHAINID", "SELFBALANCE", "BLOCKHASH", "GAS",
    "LOG0", "LOG1", "LOG2", "LOG3", "LOG4", "BLOBHASH", "BLOBBASEFEE",
}


def decode(code):
    """Linear decode.  Returns (instruction offsets, PUSH-data offsets)."""
    boundaries, pushdata = set(), set()
    pc = 0
    while pc < len(code):
        boundaries.add(pc)
        op = code[pc]
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            pushdata.update(range(pc + 1, min(pc + 1 + n, len(code))))
            pc += n
        pc += 1
    return boundaries, pushdata


# ------------------------------------------------- reference Keccak-f[1600]
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
MASK64 = (1 << 64) - 1


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64 if n % 64 else x


def keccak_f1600(a):
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & MASK64) & b[(x + 2) % 5][y])
        a[0][0] ^= RC[rnd]
    return a


def permute(lanes):
    a = [[0] * 5 for _ in range(5)]
    for i, v in enumerate(lanes):
        a[i % 5][i // 5] = v
    a = keccak_f1600(a)
    return [a[i % 5][i // 5] for i in range(25)]


# ------------------------------------------------------------------- checks
def check_codehash(runtime, artifacts):
    from Crypto.Hash import keccak
    k = keccak.new(digest_bits=256)
    k.update(runtime)
    got = "0x" + k.hexdigest()
    want = artifacts.get("_meta", {}).get("F1600_helper_codehash")
    if not want:
        print("    artifacts.json records no F1600_helper_codehash")
        return False
    print(f"    computed {got}")
    print(f"    recorded {want}")
    return got.lower() == want.lower()


def check_static(runtime):
    boundaries, pushdata = decode(runtime)
    present = sorted({OPCODES[runtime[i]] for i in boundaries
                      if OPCODES[runtime[i]] in FORBIDDEN})
    # A JUMPDEST byte inside PUSH data is not a legal jump target, so if there
    # are none the linear decode above is the only possible instruction stream.
    stray = [i for i in pushdata if runtime[i] == 0x5B]
    undef = sorted({OPCODES[runtime[i]] for i in boundaries
                    if OPCODES[runtime[i]].startswith("UNDEF")})
    print(f"    {len(boundaries)} instructions, "
          f"{sum(1 for i in boundaries if runtime[i] == 0x5B)} JUMPDESTs")
    print(f"    forbidden opcodes: {present if present else 'none'}")
    print(f"    undefined opcodes: {undef if undef else 'none'}")
    print(f"    JUMPDEST bytes inside PUSH data (unreachable): {len(stray)}")
    return not present and not undef


def check_behaviour(runtime):
    from eth_tester import EthereumTester, PyEVMBackend
    from web3 import Web3, EthereumTesterProvider

    init = bytes.fromhex("61" + f"{len(runtime):04x}" + "80600a3d393df3") + runtime
    params = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 200_000_000})
    w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=params))))
    me = w3.eth.accounts[0]
    txh = w3.eth.send_transaction({"from": me, "data": "0x" + init.hex(), "gas": 100_000_000})
    addr = w3.eth.wait_for_transaction_receipt(txh)["contractAddress"]

    def call(data):
        return bytes(w3.eth.call({"to": addr, "data": "0x" + data.hex(), "gas": 150_000_000}))

    # -- path A: exactly 800 bytes of calldata is the raw permutation.
    #    State is 25 lanes, one 64-bit lane right-aligned per 32-byte word.
    def perm_call(lanes):
        out = call(b"".join(v.to_bytes(32, "big") for v in lanes))
        return [int.from_bytes(out[i * 32:(i + 1) * 32], "big") for i in range(25)]

    states = [[0] * 25, [1] + [0] * 24, [MASK64] * 25]
    for seed in range(12):
        rng = random.Random(seed)
        states.append([rng.randrange(1 << 64) for _ in range(25)])

    perm_ok = sum(perm_call(s) == permute(list(s)) for s in states)
    zero_lane0 = perm_call([0] * 25)[0]
    print(f"    Keccak-f[1600]: {perm_ok}/{len(states)} states match the reference")
    print(f"    all-zero state -> lane0 = {zero_lane0:016x} "
          f"(FIPS 202: f1258f7940e1dde7)")

    # lanes must not bleed into the unused high 192 bits
    out = call(b"".join(v.to_bytes(32, "big") for v in [MASK64] * 25))
    clean = all(int.from_bytes(out[i * 32:i * 32 + 24], "big") == 0 for i in range(25))
    print(f"    output lanes clean (high 192 bits zero): {clean}")

    # -- path B: any other length is the SHAKE256 sponge.
    #    Sizes below straddle the 136-byte rate boundary, where padding bugs live,
    #    and include the ML-DSA-65 public key (1952) and signature (3309) sizes.
    sizes = [0, 1, 31, 32, 33, 135, 136, 137, 168, 271, 272, 273, 1952, 3309]
    cases = [b"", b"abc"]
    for n in sizes:
        rng = random.Random(n)
        cases += [bytes(n), b"\xff" * n, bytes(rng.randrange(256) for _ in range(n))]
    shake_ok = 0
    for data in cases:
        got = call(data)
        if got == hashlib.shake_256(data).digest(len(got)):
            shake_ok += 1
    print(f"    SHAKE256: {shake_ok}/{len(cases)} inputs match hashlib")

    return perm_ok == len(states) and shake_ok == len(cases) and clean \
        and zero_lane0 == 0xF1258F7940E1DDE7


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runtime", default=os.path.join(HERE, "f1600_helper_runtime.hex"))
    ap.add_argument("--artifacts", default=os.path.join(HERE, "artifacts.json"))
    a = ap.parse_args()

    runtime = bytes.fromhex(open(a.runtime).read().strip().removeprefix("0x"))
    artifacts = json.load(open(a.artifacts))
    print(f"helper runtime: {a.runtime} ({len(runtime)} bytes)\n")

    results = []
    for name, fn in (("codehash matches artifacts.json", lambda: check_codehash(runtime, artifacts)),
                     ("no state/external/env opcodes", lambda: check_static(runtime)),
                     ("behaves as Keccak-f[1600] and SHAKE256", lambda: check_behaviour(runtime))):
        print(f"{name}")
        try:
            ok = fn()
        except Exception as exc:
            print(f"    ERROR {type(exc).__name__}: {exc}")
            ok = False
        print(f"    -> {'PASS' if ok else 'FAIL'}\n")
        results.append((name, ok))

    bad = [n for n, ok in results if not ok]
    if bad:
        print("FAIL: " + "; ".join(bad))
        return 1
    print("PASS: the helper blob is Keccak-f[1600] / SHAKE256 and touches no state.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
