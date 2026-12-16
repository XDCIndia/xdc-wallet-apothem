"""FalconVerifier and LeanXmssVerifier on their own, in a local EVM.

usage: FALCON_PY=/path/to/falcon.py test_extra_verifiers.py [leanxmss.tsv]
The optional file is xOneRS conformance/pq-sig/leanxmss.tsv, vectors from the chain's
own implementation; its `prim` column is the expected result of the bare scheme.
"""
import os, secrets, sys
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from extra_signers import ExtraKey
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
ART = compile_all(HERE, ["FalconVerifier.sol", "LeanXmssVerifier.sol"])
g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=g))))
me, res = w3.eth.accounts[0], []


def check(name, ok, extra=""):
    res.append(bool(ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name} {extra}")


def deploy(name, *a):
    x = ART[name]
    h = w3.eth.contract(abi=x["abi"], bytecode=x["evm"]["bytecode"]["object"]).constructor(*a).transact(
        {"from": me, "gas": 16_000_000})
    return w3.eth.contract(address=w3.eth.wait_for_transaction_receipt(h)["contractAddress"], abi=x["abi"])


def verify(v, *a):
    try:
        return v.functions.verify(*a).call({"gas": 50_000_000})
    except Exception as e:
        return "revert " + str(e)[:60]


def flip(b, i, m=1):
    b = bytearray(b)
    b[i] ^= m
    return bytes(b)


for scheme, v in (("Falcon-512", deploy("FalconVerifier", 9)), ("Falcon-1024", deploy("FalconVerifier", 10)),
                  ("leanXMSS", deploy("LeanXmssVerifier"))):
    print(scheme, "runtime", len(w3.eth.get_code(v.address)), "bytes")
    k, other, h = ExtraKey(scheme), ExtraKey(scheme), secrets.token_bytes(32)
    sig = k.sign(h)
    check("valid", verify(v, k.pk, h, sig) is True)
    print("         call gas incl. calldata", v.functions.verify(k.pk, h, sig).estimate_gas({"from": me}))
    check("four more valid messages", all(verify(v, k.pk, m, k.sign(m)) is True
                                          for m in (secrets.token_bytes(32) for _ in range(4))))
    check("other message", verify(v, k.pk, secrets.token_bytes(32), sig) is False)
    check("other key", verify(v, other.pk, h, sig) is False)
    bad = [i for i in [0, 1, 5, 40, 41, 60, 200, 400, len(sig) // 2, len(sig) - 1] if verify(v, k.pk, h, flip(sig, i)) is not False]
    check("one bit changed at 10 places in the signature", not bad, bad or "")
    bad = [i for i in [0, 1, 17, 18, 35, len(k.pk) // 2, len(k.pk) - 1] if verify(v, flip(k.pk, i), h, sig) is not False]
    check("one bit changed at 7 places in the key", not bad, bad or "")
    check("one byte short, one byte long", verify(v, k.pk, h, sig[:-1]) is False and verify(v, k.pk, h, sig + b"\0") is False)
    check("all-zero signature", verify(v, k.pk, h, bytes(len(sig))) is False)
    if scheme == "leanXMSS" and len(sys.argv) > 1:
        n = good = 0
        wrong = []
        rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
        col = {c.lstrip("# "): i for i, c in enumerate(rows[0])}
        for r in rows[1:]:
            pk, m, item = (bytes.fromhex(r[col[c]]) for c in ("pk_hex", "msg36_hex", "item_hex"))
            want, s = r[col["prim"]] == "accept", item[65:]  # 65-byte ECDSA half, then leanXMSS
            got = v.functions.verifyMessage(pk, m, s).call({"gas": 50_000_000})
            n, good = n + 1, good + got
            if got != want:
                wrong.append((r[0], want, got))
        check(f"chain vectors: {n} rows, {good} valid", n and not wrong, wrong[:6] or "")

print(f"{sum(res)}/{len(res)} passed")
sys.exit(0 if all(res) else 1)
