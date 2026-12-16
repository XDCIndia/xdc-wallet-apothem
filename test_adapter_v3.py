"""MLDSA65Adapter with the real Solidity ML-DSA-65 verifier: issues #1 and #11.

#1:  an adapter can advertise one key and use another. verify_deployment.py must see it,
     and HybridAccountV3 must refuse it at setup when the owner signs with the real key.
#11: the verifier needs t1 as NTT(t1 * 2^13). A key stored in another form must be refused.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "xdc-post-quantum-wallet"))
SRC = open(os.path.join(HERE, "test_hybrid_v3.py"), encoding="utf-8").read()
exec(SRC[:SRC.index('print("\\n1. every scheme')])  # the V3 harness: deploy, account, pay, check
import expand65
import verify_deployment as vd

A = vd.ART
ART.update({k: {"abi": A[k]["abi"], "evm": {"bytecode": {"object": A[k]["bytecode"]}}} for k in ("ZKNOX_dilithium65", "MLDSA65Adapter")})
code = bytes.fromhex(open(os.path.join(HERE, "xdc-post-quantum-wallet", "f1600_helper_runtime.hex")).read().strip().removeprefix("0x"))
h = w3.eth.send_transaction({"from": me, "gas": 25_000_000, "data": b"\x61" + len(code).to_bytes(2, "big") + bytes.fromhex("8061000b5f395ff3") + code})
zk = deploy("ZKNOX_dilithium65", w3.eth.wait_for_transaction_receipt(h).contractAddress)


def adapter(raw, stored):
    ptr = zk.functions.setKey(stored).call({"from": me, "gas": 25_000_000})
    assert send(zk.functions.setKey(stored))["status"] == 1
    return deploy("MLDSA65Adapter", zk.address, raw, *(Web3.to_checksum_address(ptr[i:i + 20]) for i in (0, 20)))


def wrong_form(pk, change):
    """The same key with t1 stored as change(t1)."""
    keep, expand65.ntt = expand65.ntt, change
    try:
        return expand65.blob(pk)
    finally:
        expand65.ntt = keep


quiet = dict(say=lambda *_: None)
k, evil = PQKey("ML-DSA-65"), PQKey("ML-DSA-65")
good = adapter(k.pk, expand65.blob(k.pk))
ks = Keyset([k], [good.address])

print("control: an honest adapter")
check("verify_deployment.py accepts it", vd.check(w3, good.address, k.pk, **quiet) == [])
acct = account(ks)
check("V3 accepts it and pays", send(pay(acct, ks))["status"] == 1)

print("#1 the adapter advertises one key and stores another")
bad = adapter(k.pk, expand65.blob(evil.pk))
check("the advertised hash looks right", bad.functions.pkHash().call() == k.key_hash)
p = vd.check(w3, bad.address, k.pk, **quiet)
check("verify_deployment.py finds it", len(p) == 1 and "NOT the expansion" in p[0], p)
deploy_refused("V3 refuses it when the owner's real key signs", Keyset([k], [bad.address]), "QuantumAuthFailed")
check("wrong key for an honest adapter is reported", "pkHash" in vd.check(w3, good.address, evil.pk, **quiet)[0])
check("a short key is reported", "expected 1952" in vd.check(w3, good.address, k.pk[:-1], **quiet)[0])

print("#11 t1 stored in another form")
orig = expand65.ntt
half = pow(1 << 13, -1, expand65.Q)
for name, f in {"t1 as it is": lambda t: [c * half % expand65.Q for c in t],
                "t1 * 2^13 without the NTT": lambda t: list(t),
                "NTT(t1) without 2^13": lambda t: orig([c * half % expand65.Q for c in t])}.items():
    a = adapter(k.pk, wrong_form(k.pk, f))
    deploy_refused(f"V3 refuses {name}", Keyset([k], [a.address]), "QuantumAuthFailed")
    check("  and verify_deployment.py finds it", len(vd.check(w3, a.address, k.pk, **quiet)) == 1)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
