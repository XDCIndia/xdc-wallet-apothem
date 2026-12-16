"""HybridAccountV2 against a chain's REAL ML-DSA-65 precompile (no stubs).

usage: live_v2_precompile.py RPC KEYS.json [precompile]
KEYS.json needs "relayer_sk", a funded throwaway key. Uses fresh wallet keys.
Exit 0 = a valid payment went through and an invalid one did not.
"""
import os, sys, json, secrets
from live_common import Live, compile_all, ecdsa_sign, new_owner
from cryptography.hazmat.primitives.asymmetric import mldsa

HERE = os.path.dirname(os.path.abspath(__file__))
L = Live(sys.argv[1], sys.argv[2], compile_all(HERE, ["HybridAccountV2.sol"]))
PC = L.w3.to_checksum_address(sys.argv[3] if len(sys.argv) > 3 else "0x" + "0113".zfill(40))
owner_sk, owner = new_owner()
pq = mldsa.MLDSA65PrivateKey.generate()
pk = pq.public_key().public_bytes_raw()

# The fallback verifier must never be reached here: point it at the relayer (no code).
acct = L.deploy("HybridAccountV2", owner, L.me, PC, pk, L.w3.keccak(pk))
L.send("fund wallet", {"to": acct.address}, 60_000, value=10**15)
to = L.w3.to_checksum_address("0x" + secrets.token_hex(20))
call = (to, 10**14, b"")
deadline = 2**40
h = acct.functions.digest(1, 0, 0, deadline, acct.functions.callHash(call).call()).call()
v, r, s = ecdsa_sign(owner_sk, h)
sig = pq.sign(h)
bad = bytearray(sig); bad[100] ^= 1
r1 = L.call("invalid ML-DSA signature (must fail)", acct.functions.execute(call, (0, deadline, v, r, s, pk, bytes(bad))))
r2 = L.call("valid payment (must succeed)", acct.functions.execute(call, (0, deadline, v, r, s, pk, sig)))
ok = r1.status == 0 and r2.status == 1 and L.w3.eth.get_balance(to) == 10**14
print("RESULT", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
