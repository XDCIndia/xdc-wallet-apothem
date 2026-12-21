"""HybridAccountV3 suite. Every signature is real: ML-DSA via OpenSSL, SLH-DSA via the
slh-dsa package, checked by emulated XDC precompiles (pq_precompiles.py). No stub
verifiers, because stubs are how v2's wrong precompile input order went unnoticed.
"""
import ast, os, re, sys
import pq_precompiles
pq_precompiles.install()
from eth_abi import encode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from hybrid_v3 import *
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
ART = compile_all(HERE, ["HybridAccountV3.sol", "PQVerifiers.sol", "HybridAccountV2.sol",
                         "HybridAccountV2Helpers.sol"])
g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
tester = EthereumTester(PyEVMBackend(genesis_parameters=g))
w3 = Web3(EthereumTesterProvider(tester))
me = w3.eth.accounts[0]
PASS, FAIL = [], []
DELAY = 3600
Z = b"\0" * 32
ERR = {Web3.keccak(text="%s(%s)" % (e["name"], ",".join(i["type"] for i in e["inputs"])))[:4].hex(): e["name"]
       for e in ART["HybridAccountV3"]["abi"] if e["type"] == "error"}


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}{'  ' + str(detail) if detail else ''}")


def deploy(name, *args):
    a = ART[name]
    h = w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"]).constructor(*args).transact(
        {"from": me, "gas": 25_000_000})
    rc = w3.eth.wait_for_transaction_receipt(h)
    assert rc["status"] == 1, name
    return w3.eth.contract(address=rc["contractAddress"], abi=a["abi"])


def why(fn):
    """None if the call would succeed, else the custom error name."""
    try:
        fn.call({"from": me, "gas": 25_000_000})
        return None
    except Exception as e:
        m = re.search(r"b(['\"]).*\1", str(e), re.S)  # eth-tester puts the raw revert bytes in the message
        raw = ast.literal_eval(m.group(0)) if m else b""
        return ERR.get(raw[:4].hex(), f"unknown revert {raw[:40]!r} {e!r:.80}")


def send(fn):
    rc = w3.eth.wait_for_transaction_receipt(fn.transact({"from": me, "gas": 25_000_000}))
    return rc


def refused(name, fn, error):
    e = why(fn)
    check(name, e == error, e)


def verifier(scheme, addr=None, layout=PK_SIG_MSG):
    a, npk, nsig = SCHEMES[scheme]
    return deploy("PrecompileVerifier", scheme, Web3.to_checksum_address("0x%040x" % (addr or a)), npk, nsig, layout, 0).address


def account(ks, delay=DELAY, fund=True):
    acct = deploy("HybridAccountV3", ks.owner, ks.signers, delay, NO_ENTRYPOINT, ks.sigs(setup_digest(ks, delay)))
    if fund:
        w3.eth.send_transaction({"from": me, "to": acct.address, "value": w3.to_wei(10, "ether")})
    return acct


V65, V44, VSLH = verifier("ML-DSA-65"), verifier("ML-DSA-44"), verifier("SLH-DSA-SHA2-128s")
V65_WRONG = verifier("ML-DSA-65", layout=PK_MSG_SIG)
V87 = verifier("ML-DSA-87")  # precompile not present in this EVM
V44_BNB = verifier("ML-DSA-44", addr=0x71, layout=PK_MSG_SIG)
sink, bad, boom = deploy("Sink"), deploy("Reverter"), deploy("Boomer")
k65, k44, kslh = PQKey("ML-DSA-65"), PQKey("ML-DSA-44"), PQKey("SLH-DSA-SHA2-128s")


def setup_digest(ks, delay, entry_point=NO_ENTRYPOINT):
    import hashlib
    sha = lambda b: hashlib.sha256(b).digest()
    cfg = sha(encode(["address", "(address,bytes32)[]"], [ks.owner, ks.signers]))
    return sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"],
                      [sha(b"XDC-HybridAccount-v3-setup"), w3.eth.chain_id, cfg, delay, entry_point]))


def pay(acct, ks, channel=0, to=None, value=10**18, **kw):
    c = (to or sink.address, value, b"")
    return acct.functions.execute(c, auth(acct, ks, EXECUTE, acct.functions.callHash(c).call(), channel, **kw))


def deploy_refused(name, ks, error, proof=None, owner=None, signers=None):
    C = w3.eth.contract(abi=ART["HybridAccountV3"]["abi"], bytecode=ART["HybridAccountV3"]["evm"]["bytecode"]["object"])
    args = (owner or ks.owner, ks.signers if signers is None else signers, DELAY, NO_ENTRYPOINT, proof or ks.sigs(setup_digest(ks, DELAY)))
    data = C.constructor(*args).data_in_transaction

    class F:
        def call(self, tx):
            return w3.eth.call(dict(tx, data=data))
    refused(name, F(), error)


print("\n1. every scheme combination pays, through real verification")
size = len(ART["HybridAccountV3"]["evm"]["deployedBytecode"]["object"]) // 2
check("runtime fits the 24,576-byte limit", size <= 24576, f"{size} bytes")
sets = {"ML-DSA-65": ([k65], [V65]), "ML-DSA-44": ([k44], [V44]), "SLH-DSA-128s": ([kslh], [VSLH]),
        "ML-DSA-65 + SLH-DSA-128s": ([k65, kslh], [V65, VSLH]),
        "ML-DSA-44 + ML-DSA-65 + SLH-DSA-128s": ([k44, k65, kslh], [V44, V65, VSLH]),
        "ML-DSA-44, BNB input order": ([k44], [V44_BNB])}
for n, (ks_, vs_) in sets.items():
    ks = Keyset(ks_, vs_); acct = account(ks); b = w3.eth.get_balance(sink.address)
    rc = send(pay(acct, ks))
    check(f"ECDSA + {n}", rc["status"] == 1 and w3.eth.get_balance(sink.address) - b == 10**18)

print("\n2. a set that cannot work is refused at deployment, not after funding")
deploy_refused("wrong input order (the v2 bug)", Keyset([k65], [V65_WRONG]), "QuantumAuthFailed")
deploy_refused("precompile absent on this chain", Keyset([PQKey("ML-DSA-87")], [V87]), "QuantumAuthFailed")
deploy_refused("key belongs to another scheme", Keyset([k44], [V65]), "QuantumAuthFailed")
deploy_refused("verifier has no code", Keyset([k65], [me]), "BadSignerSet")
two = Keyset([k65, k65], [V65, V65])
deploy_refused("same key listed twice", two, "BadSignerSet")
deploy_refused("no post-quantum signer", Keyset([], []), "BadSignerSet")
deploy_refused("five signers", Keyset([k65] * 5, [V65] * 5), "BadSignerSet")
o = Keyset([k65], [V65])
deploy_refused("owner without proof", o, "ClassicalAuthFailed", owner=me)

print("\n3. every signature is required, in order, over this exact operation")
ks = Keyset([k65, kslh], [V65, VSLH]); acct = account(ks)
c = (sink.address, 10**18, b"")
ch = acct.functions.callHash(c).call()
good = auth(acct, ks, EXECUTE, ch)
v, r, s, pq = good[2]
X = lambda pq_, v_=v, r_=r, s_=s, c_=c: acct.functions.execute(c_, (0, good[1], (v_, r_, s_, pq_)))
flip = lambda b: bytes([b[0] ^ 1]) + b[1:]
check("control: the untouched authorisation is valid", why(X(pq)) is None)
refused("drop SLH-DSA", X(pq[:1]), "WrongSignatureCount")
refused("drop ML-DSA", X(pq[1:]), "WrongSignatureCount")
refused("no post-quantum signatures", X([]), "WrongSignatureCount")
refused("extra signature", X(pq + [pq[0]]), "WrongSignatureCount")
refused("swap signer order", X(pq[::-1]), "WrongKey")
refused("use ML-DSA twice", X([pq[0], pq[0]]), "WrongKey")
refused("bad ML-DSA signature", X([(pq[0][0], flip(pq[0][1])), pq[1]]), "QuantumAuthFailed")
refused("bad SLH-DSA signature", X([pq[0], (pq[1][0], flip(pq[1][1]))]), "QuantumAuthFailed")
refused("ML-DSA signature one byte long", X([(pq[0][0], pq[0][1] + b"\0"), pq[1]]), "QuantumAuthFailed")
refused("ML-DSA signature one byte short", X([(pq[0][0], pq[0][1][:-1]), pq[1]]), "QuantumAuthFailed")
ak = PQKey("ML-DSA-65")
h = acct.functions.digest(EXECUTE, 0, 0, good[1], ch).call()
refused("attacker's ML-DSA key and signature", X([(ak.pk, ak.sign(h)), pq[1]]), "WrongKey")
refused("attacker's ECDSA signature", X(pq, *Keyset([], []).ecdsa(h)), "ClassicalAuthFailed")
refused("high-s ECDSA", X(pq, 55 - v, r, (ORDER - int.from_bytes(s, "big")).to_bytes(32, "big")), "NonCanonicalSignature")
refused("amount changed after signing", X(pq, c_=(sink.address, 2 * 10**18, b"")), "ClassicalAuthFailed")
refused("recipient changed after signing", X(pq, c_=(me, 10**18, b"")), "ClassicalAuthFailed")
refused("future sequence", pay(acct, ks, sequence=1), "ClassicalAuthFailed")
refused("expired", pay(acct, ks, deadline=1), "Expired")
refused("execute authorisation used as cancel", acct.functions.cancel(good), "ClassicalAuthFailed")
other = account(ks)
refused("replay on another account with the same keys", other.functions.execute(c, good), "ClassicalAuthFailed")
check("the authorisation pays once", send(X(pq))["status"] == 1)
refused("and cannot be replayed", X(pq), "ClassicalAuthFailed")

print("\n4. v2 behaviour kept: channels, cancel, batch, bounded returndata, reentrancy")
refused("reverting recipient fails", pay(acct, ks, 7, to=bad.address), "CallFailed")
check("another channel still pays", send(pay(acct, ks, 8))["status"] == 1)
check("cancel", send(acct.functions.cancel(auth(acct, ks, CANCEL, Z, 7)))["status"] == 1 and acct.functions.sequences(7).call() == 1)
cs = [(sink.address, 1, b""), (sink.address, 2, b"")]
check("batch", send(acct.functions.executeBatch(cs, auth(acct, ks, BATCH, acct.functions.batchHash(cs).call())))["status"] == 1)
cs = [(sink.address, 1, b""), (bad.address, 2, b"")]
refused("batch is all or nothing", acct.functions.executeBatch(cs, auth(acct, ks, BATCH, acct.functions.batchHash(cs).call())), "CallFailed")
refused("empty batch", acct.functions.executeBatch([], auth(acct, ks, BATCH, Z)), "EmptyBatch")
c = (boom.address, 0, b"\1")
rc = send(acct.functions.execute(c, auth(acct, ks, EXECUTE, acct.functions.callHash(c).call())))
check("100,000-byte returndata is capped", rc["status"] == 1 and len(acct.events.ReturndataTruncated().process_log(rc["logs"][0])["args"]) == 3)
re_ = deploy("Reenterer")
inner = pay(acct, ks, 20)
send(re_.functions.arm(acct.address, bytes.fromhex(inner._encode_transaction_data()[2:])))
rc = send(pay(acct, ks, 21, to=re_.address))
check("reentrant payment blocked", rc["status"] == 1 and re_.functions.tried().call() and not re_.functions.succeeded().call()
      and acct.functions.sequences(20).call() == 0)

print("\n5. changing signature schemes")
old = Keyset([k65], [V65]); acct = account(old)
new = Keyset([PQKey("ML-DSA-44"), kslh], [V44, VSLH])
cfg = lambda k: acct.functions.configHash(k.owner, k.signers).call()
prf = lambda k: k.sigs(acct.functions.rotationProofDigest(k.owner, k.signers).call())
prop = lambda k, by, proof=None: acct.functions.proposeRotation(k.owner, k.signers, auth(acct, by, ROTATE, cfg(k), 100), proof or prf(k))
refused("new set cannot propose itself", prop(new, new), "WrongSignatureCount")
bk = Keyset([PQKey("ML-DSA-65")], [V65_WRONG])
refused("new set that cannot verify", prop(bk, old), "QuantumAuthFailed")
refused("proof signed by the wrong keys", prop(new, old, prf(Keyset(new.pq, new.verifiers))), "ClassicalAuthFailed")
refused("proof replayed from another account", prop(new, old, new.sigs(other.functions.rotationProofDigest(new.owner, new.signers).call())), "ClassicalAuthFailed")
refused("apply with nothing pending", acct.functions.applyRotation(new.owner, new.signers), "NoSuchRotation")
check("proposal accepted", send(prop(new, old))["status"] == 1)
refused("apply before the delay", acct.functions.applyRotation(new.owner, new.signers), "RotationNotReady")
refused("apply a different set", acct.functions.applyRotation(me, new.signers), "NoSuchRotation")
refused("new set cannot pay yet", pay(acct, new), "WrongSignatureCount")
check("old set still pays", send(pay(acct, old))["status"] == 1)
can = lambda by: acct.functions.cancelRotation(auth(acct, by, CANCEL_ROTATION, acct.functions.pendingConfig().call(), 100))
refused("new set cannot cancel", can(new), "WrongSignatureCount")
check("old set can cancel", send(can(old))["status"] == 1)
refused("a cancelled rotation cannot be applied", acct.functions.applyRotation(new.owner, new.signers), "NoSuchRotation")
send(prop(new, old))
presigned = pay(acct, old, 50)
check("control: pre-signed payment valid before the switch", why(presigned) is None)
tester.time_travel(w3.eth.get_block("latest")["timestamp"] + DELAY + 1); tester.mine_block()
check("anyone can apply after the delay", send(acct.functions.applyRotation(new.owner, new.signers))["status"] == 1 and acct.functions.epoch().call() == 1)
check("new set pays", send(pay(acct, new))["status"] == 1)
refused("old set is out", pay(acct, old), "WrongSignatureCount")
refused("payments pre-signed under the old set are void", presigned, "WrongSignatureCount")
send(prop(old, new)); tester.time_travel(w3.eth.get_block("latest")["timestamp"] + DELAY + 1); tester.mine_block()
send(acct.functions.applyRotation(old.owner, old.signers))
refused("and stay void after rotating back to the same keys", presigned, "ClassicalAuthFailed")
check("rotated-back set pays", send(pay(acct, old))["status"] == 1)

print("\n6. ERC-1271")
m = Web3.keccak(b"hello")
enc = lambda sg: encode(["(uint8,bytes32,bytes32,(bytes,bytes)[])"], [sg])
is_ok = lambda a, hh, b: a.functions.isValidSignature(hh, b).call().hex() == "1626ba7e"
good = enc(old.sigs(acct.functions.messageDigest(m).call()))
check("valid message signature", is_ok(acct, m, good))
check("other message refused", not is_ok(acct, Web3.keccak(b"bye"), good))
check("signature over the bare hash refused", not is_ok(acct, m, enc(old.sigs(m))))
check("garbage returns 0, does not revert", not is_ok(acct, m, b"\1\2\3"))
c = (sink.address, 1, b""); seq = acct.functions.sequences(0).call()
pd = acct.functions.digest(EXECUTE, 0, seq, 2**40, acct.functions.callHash(c).call()).call()
mdig = old.sigs(acct.functions.messageDigest(pd).call())
refused("a payment digest signed as a message cannot pay", acct.functions.execute(c, (0, 2**40, mdig)), "ClassicalAuthFailed")

print("\n7. v2 regression: real ML-DSA-65 through XDC's input order")
o = Keyset([k65], [V65])
v2 = deploy("HybridAccountV2", o.owner, sink.address, Web3.to_checksum_address("0x%040x" % 0x113), k65.pk, Z)
w3.eth.send_transaction({"from": me, "to": v2.address, "value": 10**18})
c = (sink.address, 10**17, b"")
hh = v2.functions.digest(1, 0, 0, 2**40, v2.functions.callHash(c).call()).call()
v2x = lambda sg: v2.functions.execute(c, (0, 2**40, *o.ecdsa(hh), k65.pk, sg))
check("valid payment succeeds", why(v2x(k65.sign(hh))) is None and send(v2x(k65.sign(hh)))["status"] == 1)
check("invalid signature refused", why(v2x(flip(k65.sign(hh)))) is not None)
check("ERC-1271 uses the precompile too", v2.functions.isValidSignature(m, encode(
    ["uint8", "bytes32", "bytes32", "bytes", "bytes"], [*o.ecdsa(m), k65.pk, k65.sign(m)])).call().hex() == "1626ba7e")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
