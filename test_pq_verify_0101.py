"""xOne's generic PQ_VERIFY precompile at 0x0101 behind PrecompileVerifier.

The emulated precompile (pq_precompiles.py) copies xOneRS e43e5b7b, and this file pins it
to the chain: fixtures/xone5051-pq-verify-vectors.json are the fresh vectors that were sent
to the live 5051 node on 2026-12-21, fixtures/xone5051-pq-verify-probe.txt is what it
answered. The probe's own encoder is copied below unchanged, so the bytes PrecompileVerifier
sends are compared with the bytes the live node accepted, not with our own reading of the
Rust source. Every signature below is real.
"""
import json, os, sys
import pq_precompiles as pp
pp.install()
from eth_abi import encode
from web3 import Web3
from hybrid_v3 import *

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "test_hybrid_v3.py"), encoding="utf-8").read()
exec(SRC[:SRC.index('print("\\n1. every scheme')])  # the V3 harness: deploy, account, pay, check
V = json.load(open(os.path.join(HERE, "fixtures", "xone5051-pq-verify-vectors.json")))
NAME = {"ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
        "SLH-sha2_128s": "SLH-DSA-SHA2-128s", "SLH-sha2_192s": "SLH-DSA-SHA2-192s"}


def flip(h):  # the probe's tamper: one bit of byte 10
    b = bytearray(bytes.fromhex(h)); b[10] ^= 1
    return b.hex()


def probe_abi(sid, v, tamper=False):  # copied from the live probe (test_precompiles.py)
    pk, msg, sig = bytes.fromhex(v["pk"]), bytes.fromhex(v["msg"]), bytes.fromhex(flip(v["sig"]) if tamper else v["sig"])
    def enc(b): return len(b).to_bytes(32, "big") + b + b"\0" * ((-len(b)) % 32)
    parts = [enc(pk), enc(msg), enc(sig)]; head = sid.to_bytes(32, "big"); off = 128
    for p in parts: head += off.to_bytes(32, "big"); off += len(p)
    return head + b"".join(parts)


print("\n1. the live 5051 answers, reproduced by the emulator")
# (scheme id, vector, tamper) -> what 5051 answered, from fixtures/xone5051-pq-verify-probe.txt
LIVE = [(2, "ML-DSA-65", False, 1), (2, "ML-DSA-65", True, 0), (3, "ML-DSA-87", False, 1),
        (4, "SLH-sha2_128s", False, 1), (4, "SLH-sha2_128s", True, 0), (8, "ML-DSA-44", False, 1),
        (8, "ML-DSA-44", True, 0), (0x0C, "SLH-sha2_192s", False, 1), (0x0C, "SLH-sha2_128s", False, 0),
        (0x63, "ML-DSA-65", False, 0), (3, "ML-DSA-65", False, 0)]
probe = open(os.path.join(HERE, "fixtures", "xone5051-pq-verify-probe.txt"), encoding="utf-8").read()
for sid, k, t, want in LIVE:
    line = f"0x0101 scheme {sid:#06x} {k} {'tamper' if t else 'valid'}"
    if sid == 3 and k == "ML-DSA-65":
        line = "0x0101 scheme 3 with ML-DSA-65 data"
    seen = [l for l in probe.splitlines() if l.startswith(line)]
    check(f"fixture: 5051 answered {want} to {line[7:]}", len(seen) == 1 and f"call=000{want}" in seen[0])
    data = probe_abi(sid, V[k], t)
    check(f"emulator answers {want} to the same bytes", pp.pq_verify_0101(data) == bool(want))
    v = V[k]
    ours = encode(["uint256", "bytes", "bytes", "bytes"], [sid, bytes.fromhex(v["pk"]), bytes.fromhex(v["msg"]),
                  bytes.fromhex(flip(v["sig"]) if t else v["sig"])])
    if not t and sid != 0x63:
        check(f"eth_abi gives the probe's exact bytes ({k})", ours == data)

print("\n2. anything not canonical is refused, as decode_pq_verify_abi does")
v = V["ML-DSA-44"]
good = probe_abi(8, v)
mut = lambda at, b: good[:at] + b + good[at + len(b):]
check("control: canonical input accepted", pp.pq_verify_0101(good))
check("non-zero byte in the scheme word refused", not pp.pq_verify_0101(mut(0, b"\1")))
check("pk offset below 128 refused", not pp.pq_verify_0101(mut(32, (96).to_bytes(32, "big"))))
check("pk offset not 32-aligned refused", not pp.pq_verify_0101(mut(32, (129).to_bytes(32, "big"))))
check("non-zero padding refused", len(bytes.fromhex(v["sig"])) % 32 and not pp.pq_verify_0101(good[:-1] + b"\1"))
check("truncated input refused", not pp.pq_verify_0101(good[:-32]))
check("shorter than 128 bytes refused", not pp.pq_verify_0101(good[:100]))
check("over 64 KiB refused", not pp.pq_verify_0101(good + b"\0" * 65536))
check("unknown scheme id answers 0", not pp.pq_verify_0101(probe_abi(0x63, v)))

print("\n3. PrecompileVerifier, layout ABI_SCHEME_PK_MSG_SIG")
gen = lambda s, sid=None, addr=PQ_VERIFY: deploy("PrecompileVerifier", s, Web3.to_checksum_address("0x%040x" % addr),
                                                 *sizes(s), ABI_SCHEME_PK_MSG_SIG, SCHEME_IDS[s] if sid is None else sid).address
C = w3.eth.contract(abi=ART["PrecompileVerifier"]["abi"], bytecode=ART["PrecompileVerifier"]["evm"]["bytecode"]["object"])
def ctor_refused(*a):
    try:
        w3.eth.call({"from": me, "data": C.constructor(*a).data_in_transaction})
        return False
    except Exception:
        return True
P101 = Web3.to_checksum_address("0x%040x" % PQ_VERIFY)
check("generic layout without a scheme id cannot be deployed", ctor_refused("x", P101, 1312, 2420, ABI_SCHEME_PK_MSG_SIG, 0))
check("fixed layout with a scheme id cannot be deployed", ctor_refused("x", P101, 1312, 2420, PK_SIG_MSG, 8))
KEYS = {s: PQKey(s) for s in SCHEME_IDS}
VG = {s: gen(s) for s in SCHEME_IDS}
d = Web3.keccak(b"pq-wallet-v4 0x0101 digest")
for s, k in KEYS.items():
    vv = w3.eth.contract(address=VG[s], abi=ART["PrecompileVerifier"]["abi"])
    sig = k.sign(d)
    del pp.LAST_0101[:]
    ok = vv.functions.verify(k.pk, d, sig).call()
    sent = pp.LAST_0101[-1] if pp.LAST_0101 else b""
    same = sent == probe_abi(SCHEME_IDS[s], {"pk": k.pk.hex(), "msg": d.hex(), "sig": sig.hex()})
    check(f"{s} (id {SCHEME_IDS[s]:#04x}) verifies, input byte-identical to the live probe's", ok and same, len(sent))
    check(f"{s} tampered signature refused", not vv.functions.verify(k.pk, d, bytes.fromhex(flip(sig.hex()))).call())
    check(f"{s} other digest refused", not vv.functions.verify(k.pk, Web3.keccak(b"other"), sig).call())
wrong = w3.eth.contract(address=gen("ML-DSA-65", sid=3), abi=ART["PrecompileVerifier"]["abi"])
k = KEYS["ML-DSA-65"]
check("ML-DSA-65 key under the ML-DSA-87 id refused (length check first)", not wrong.functions.verify(k.pk, d, k.sign(d)).call())
wrong = w3.eth.contract(address=deploy("PrecompileVerifier", "x", P101, 1952, 3309, ABI_SCHEME_PK_MSG_SIG, 0x63).address,
                        abi=ART["PrecompileVerifier"]["abi"])
check("unknown scheme id refused by the precompile", not wrong.functions.verify(k.pk, d, k.sign(d)).call())
absent = w3.eth.contract(address=gen("ML-DSA-65", addr=0x0102), abi=ART["PrecompileVerifier"]["abi"])
check("no precompile at the address (no returndata) is a rejection", not absent.functions.verify(k.pk, d, k.sign(d)).call())

print("\n4. a wallet on schemes that only 0x0101 offers")
ks = Keyset([KEYS["ML-DSA-87"], KEYS["SLH-DSA-SHA2-192s"]], [VG["ML-DSA-87"], VG["SLH-DSA-SHA2-192s"]])
acct = account(ks)
b = w3.eth.get_balance(sink.address)
rc = send(pay(acct, ks))
check("ECDSA + ML-DSA-87 + SLH-DSA-192s pays through 0x0101", rc["status"] == 1 and w3.eth.get_balance(sink.address) - b == 10**18,
      f"{rc['gasUsed']} gas")
ks2 = Keyset([KEYS["ML-DSA-44"]], [VG["ML-DSA-44"]]); acct2 = account(ks2)
check("ECDSA + ML-DSA-44 (0x0101) pays", send(pay(acct2, ks2))["status"] == 1)
c = (sink.address, 10**18, b"")
a = auth(acct, ks, EXECUTE, acct.functions.callHash(c).call())
v_, r_, s_, pq_ = a[2]
pq_ = [pq_[0], (pq_[1][0], bytes.fromhex(flip(pq_[1][1].hex())))]
refused("bad SLH-DSA-192s signature refused", acct.functions.execute(c, (a[0], a[1], (v_, r_, s_, pq_))), "QuantumAuthFailed")
deploy_refused("a wallet whose 0x0101 scheme id is wrong cannot be created",
               Keyset([KEYS["ML-DSA-65"]], [gen("ML-DSA-65", sid=3)]), "QuantumAuthFailed")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
