"""HybridAccountV3 on a live XDC chain with its real post-quantum precompiles.

usage: live_v3.py RPC KEYS.json [MLDSA65Adapter address]
KEYS.json: "relayer_sk" (funded throwaway key); with an adapter address also
"mldsa65_seed", the key that adapter was deployed for. Wallet keys are fresh.
"""
import hashlib, os, secrets, sys, json, time
from cryptography.hazmat.primitives.asymmetric import mldsa
from eth_abi import encode
from hybrid_v3 import *
from live_common import Live, compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
L = Live(sys.argv[1], sys.argv[2], compile_all(HERE, ["HybridAccountV3.sol", "PQVerifiers.sol"]))
w3, DELAY, res = L.w3, 15, []
sha = lambda b: hashlib.sha256(b).digest()


def check(name, ok):
    res.append(bool(ok)); print(f"[{'PASS' if ok else 'FAIL'}] {name}")


def ver(s, layout=PK_SIG_MSG):
    a, npk, nsig = SCHEMES[s]
    return L.deploy("PrecompileVerifier", s, w3.to_checksum_address("0x%040x" % a), npk, nsig, layout, 0).address


def account(ks, must=True):
    cfg = sha(encode(["address", "(address,bytes32)[]"], [ks.owner, ks.signers]))
    h = sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"],
                   [sha(b"XDC-HybridAccount-v3-setup"), w3.eth.chain_id, cfg, DELAY, NO_ENTRYPOINT]))
    a = L.deploy("HybridAccountV3", ks.owner, ks.signers, DELAY, NO_ENTRYPOINT, ks.sigs(h), must=must)
    if a:
        L.send("fund", {"to": a.address}, 300_000, value=10**15)
    return a


def pay(a, ks, label, tamper=None):
    to = w3.to_checksum_address("0x" + secrets.token_hex(20)); c = (to, 10**14, b"")
    au = auth(a, ks, EXECUTE, a.functions.callHash(c).call())
    if tamper is not None:
        v, r, s, pq = au[2]; pq = list(pq); k, g = pq[tamper]
        pq[tamper] = (k, g[:50] + bytes([g[50] ^ 1]) + g[51:]); au = (au[0], au[1], (v, r, s, pq))
    r = L.call(label, a.functions.execute(c, au), 6_000_000)
    return r.status == 1 and w3.eth.get_balance(to) == 10**14


def present(s):
    return len(w3.eth.call({"to": w3.to_checksum_address("0x%040x" % SCHEMES[s][0]), "data": "0x00"})) == 32


V65, VSLH = ver("ML-DSA-65"), ver("SLH-DSA-SHA2-128s")
k65, k44, kslh = PQKey("ML-DSA-65"), PQKey("ML-DSA-44"), PQKey("SLH-DSA-SHA2-128s")

check("wrong input order (the v2 bug) cannot be deployed",
      account(Keyset([k65], [ver("ML-DSA-65", PK_MSG_SIG)]), must=False) is None)
if w3.eth.call({"to": w3.to_checksum_address("0x%040x" % 0x121), "data": "0x00"}) == b"":
    check("ML-DSA-87, whose precompile is not active here, cannot be deployed",
          account(Keyset([PQKey("ML-DSA-87")], [ver("ML-DSA-87")]), must=False) is None)

old = Keyset([k65], [V65]); a = account(old)
check("ECDSA + ML-DSA-65 pays", pay(a, old, "pay 65"))
check("tampered ML-DSA-65 refused", not pay(a, old, "pay 65 tampered", 0))

new = Keyset([k65, kslh], [V65, VSLH])
r = L.call("propose rotation to 65 + SLH", a.functions.proposeRotation(new.owner, new.signers,
    auth(a, old, ROTATE, a.functions.configHash(new.owner, new.signers).call()),
    new.sigs(a.functions.rotationProofDigest(new.owner, new.signers).call())), 6_000_000)
check("rotation proposed", r.status == 1)
ready = a.functions.pendingReadyAt().call()
check("apply before the delay refused", L.call("apply early", a.functions.applyRotation(new.owner, new.signers)).status == 0)
while w3.eth.get_block("latest")["timestamp"] < ready:
    time.sleep(1)
check("rotation applied", L.call("apply", a.functions.applyRotation(new.owner, new.signers)).status == 1)
check("ECDSA + ML-DSA-65 + SLH-DSA pays", pay(a, new, "pay 65+SLH"))
check("tampered SLH-DSA refused", not pay(a, new, "pay 65+SLH, SLH tampered", 1))
check("old signer set refused", not pay(a, old, "pay with old set"))

if present("ML-DSA-44"):
    k = Keyset([k44, k65, kslh], [ver("ML-DSA-44"), V65, VSLH]); b = account(k)
    check("all three schemes + ECDSA pays", pay(b, k, "pay 44+65+SLH"))
else:
    print("skip: no ML-DSA-44 precompile on this chain")

if len(sys.argv) > 3:
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(json.load(open(sys.argv[2]))["mldsa65_seed"]))
    s65 = PQKey("ML-DSA-65"); s65.pk, s65.sign = sk.public_key().public_bytes_raw(), sk.sign
    k = Keyset([s65, kslh], [w3.to_checksum_address(sys.argv[3]), VSLH]); d = account(k)
    check("pure-Solidity ML-DSA-65 verifier mixed with the SLH-DSA precompile pays", pay(d, k, "pay Solidity-65+SLH"))

print(f"{sum(res)}/{len(res)} passed")
sys.exit(0 if all(res) else 1)
