"""HybridAccountV4, its recovery modules, the SSTORE2 key pointer and PQSafeModule.

Real signatures everywhere (ML-DSA via OpenSSL, SLH-DSA via the slh-dsa package) through the
emulated precompiles of pq_precompiles.py. Each "pitfall" section is one of the design faults
found in the xOne article contracts, with a test that our contracts do not have it.
"""
import ast, hashlib, os, re, sys, warnings
warnings.filterwarnings("ignore", message="The log with transaction hash")
import pq_precompiles
pq_precompiles.install()
from eth_abi import encode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from hybrid_v3 import *
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
ART = compile_all(HERE, ["HybridAccountV4.sol", "RecoveryModules.sol", "KeyPointer.sol", "PQSafeModule.sol",
                         "HybridV4TestHelpers.sol", "HybridAccountV2Helpers.sol", "PQVerifiers.sol"])
g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
tester = EthereumTester(PyEVMBackend(genesis_parameters=g))
w3 = Web3(EthereumTesterProvider(tester))
me, stranger = w3.eth.accounts[:2]
PASS, FAIL = [], []
DELAY, DAY, ETH = 3600, 86400, 10**18
Z = b"\0" * 32
SIGS = "(uint8,bytes32,bytes32,(bytes,bytes)[])"
ERR = {}
for a in ART.values():
    for e in a["abi"]:
        if e["type"] == "error":
            ERR[Web3.keccak(text="%s(%s)" % (e["name"], ",".join(i["type"] for i in e["inputs"])))[:4].hex()] = e["name"]
sha = lambda b: hashlib.sha256(b).digest()


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}{'  ' + str(detail) if detail != '' else ''}")


def deploy(name, *args):
    a = ART[name]
    h = w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"]).constructor(*args).transact({"from": me, "gas": 25_000_000})
    rc = w3.eth.wait_for_transaction_receipt(h)
    assert rc["status"] == 1, name
    return w3.eth.contract(address=rc["contractAddress"], abi=a["abi"])


def why(fn, frm=None):
    try:
        fn.call({"from": frm or me, "gas": 25_000_000})
        return None
    except Exception as e:
        m = re.search(r"b(['\"]).*\1", str(e), re.S)
        raw = ast.literal_eval(m.group(0)) if m else b""
        return ERR.get(raw[:4].hex(), f"unknown revert {raw[:40]!r} {str(e)[:120]}")


def send(fn, frm=None):
    return w3.eth.wait_for_transaction_receipt(fn.transact({"from": frm or me, "gas": 25_000_000}))


def refused(name, fn, error, frm=None):
    e = why(fn, frm)
    check(name, e == error, e)


def later(seconds):
    tester.time_travel(w3.eth.get_block("latest")["timestamp"] + seconds)
    tester.mine_block()


def now():
    return w3.eth.get_block("latest")["timestamp"]


def verifier(scheme):
    a, npk, nsig = SCHEMES[scheme]
    return deploy("PrecompileVerifier", scheme, Web3.to_checksum_address("0x%040x" % a), npk, nsig, PK_SIG_MSG, 0).address


def setup_digest(ks, delay=DELAY, ep=NO_ENTRYPOINT):
    cfg = sha(encode(["address", "(address,bytes32)[]"], [ks.owner, ks.signers]))
    return sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"], [sha(b"XDC-HybridAccount-v4-setup"), w3.eth.chain_id, cfg, delay, ep]))


def account(ks, delay=DELAY, fund=10 * ETH):
    acct = deploy("HybridAccountV4", ks.owner, ks.signers, delay, NO_ENTRYPOINT, ks.sigs(setup_digest(ks, delay)))
    if fund:
        w3.eth.send_transaction({"from": me, "to": acct.address, "value": fund})
    return acct


def pay(acct, ks, channel=0, to=None, value=ETH, data=b"", **kw):
    c = (to or sink.address, value, data)
    return acct.functions.execute(c, auth(acct, ks, EXECUTE, acct.functions.callHash(c).call(), channel, **kw))


def batch(acct, ks, cs, channel=0):
    return acct.functions.executeBatch(cs, auth(acct, ks, 2, acct.functions.batchHash(cs).call(), channel))


SET_CAP, SCHEDULE, CANCEL_SCHEDULED, SET_FREEZE, SET_MODULE = 11, 12, 13, 14, 15
cfg = lambda acct, k: acct.functions.configHash(k.owner, k.signers).call()
prf = lambda acct, k: k.sigs(acct.functions.rotationProofDigest(k.owner, k.signers).call())


def rotate(acct, by, new, channel=100):
    return acct.functions.proposeRotation(new.owner, new.signers, auth(acct, by, ROTATE, cfg(acct, new), channel), prf(acct, new))


def set_cap(acct, ks, channel, cap, by_channel=99):
    return acct.functions.setCap(channel, cap, auth(acct, ks, SET_CAP, sha(encode(["uint192", "uint256"], [channel, cap])), by_channel))


def schedule(acct, ks, cs, release, channel=0):
    h = acct.functions.batchHash(cs).call()
    return acct.functions.schedule(cs, release, auth(acct, ks, SCHEDULE, sha(encode(["bytes32", "uint64"], [h, release])), channel))


def set_module(acct, ks, module, on=True):
    return acct.functions.setRecoveryModule(module, on, auth(acct, ks, SET_MODULE, sha(encode(["address", "bool"], [module, on])), 98))


def through(acct, ks, target, data, channel=97):
    """A call the account makes itself (msg.sender == account), signed by every key."""
    c = (target, 0, data)
    return acct.functions.execute(c, auth(acct, ks, EXECUTE, acct.functions.callHash(c).call(), channel))


def enc(contract, fn, args):
    return bytes.fromhex(contract.encode_abi(fn, args)[2:])


V44, V65, VSLH = verifier("ML-DSA-44"), verifier("ML-DSA-65"), verifier("SLH-DSA-SHA2-128s")
sink, token = deploy("Sink"), deploy("TestToken")
new_set = lambda: Keyset([PQKey("ML-DSA-44")], [V44])

print("\n1. V4 basics")
size = len(ART["HybridAccountV4"]["evm"]["deployedBytecode"]["object"]) // 2
check("runtime fits the 24,576-byte limit", size <= 24576, f"{size} bytes")
ks = Keyset([PQKey("ML-DSA-44"), PQKey("ML-DSA-65")], [V44, V65]); A = account(ks)
b = w3.eth.get_balance(sink.address)
check("ECDSA + ML-DSA-44 + ML-DSA-65 pays", send(pay(A, ks))["status"] == 1 and w3.eth.get_balance(sink.address) - b == ETH)
v, r, s_, pq = auth(A, ks, EXECUTE, A.functions.callHash((sink.address, ETH, b"")).call())[2]
refused("ECDSA alone refused", A.functions.execute((sink.address, ETH, b""), (0, 2**40, (v, r, s_, []))), "WrongSignatureCount")
check("lastActive set by an authorised action", A.functions.lastActive().call() == now())

print("\n2. spending caps (pitfall 3: actual value moved, rolling window, shared default)")
ks = new_set(); A = account(ks, fund=20 * ETH)
check("no cap: any amount", A.functions.available(0).call() == 2**256 - 1)
check("setting a cap is immediate (tighter)", send(set_cap(A, ks, 2**192 - 1, ETH))["status"] == 1 and A.functions.capOf(2**192 - 1).call() == ETH)
check("0.6 within the cap pays", send(pay(A, ks, value=6 * ETH // 10))["status"] == 1)
refused("0.6 more is over the cap", pay(A, ks, value=6 * ETH // 10), "OverCap")
refused("a batch of 0.3 + 0.3 is counted by the values it moves", batch(A, ks, [(sink.address, 3 * ETH // 10, b""), (sink.address, 3 * ETH // 10, b"")]), "OverCap")
refused("another channel shares the default allowance (no multiplying by channels)", pay(A, ks, channel=7, value=6 * ETH // 10), "OverCap")
send(token.functions.mint(A.address, 1000))
xfer = enc(token, "transfer", [stranger, 1000])
refused("a token transfer (value 0, with data) cannot pass a capped channel directly", pay(A, ks, to=token.address, value=0, data=xfer), "OverCap")
refused("nor hidden in a batch", batch(A, ks, [(sink.address, 1, b""), (token.address, 0, xfer)]), "OverCap")
later(DAY // 2)
av = A.functions.available(0).call()
check("rolling window: half a day refills half the cap, no reset", abs(av - (4 * ETH // 10 + ETH // 2)) < ETH // 1000, av)
later(DAY)
check("and never above the cap", A.functions.available(0).call() == ETH)
check("a channel with its own tighter cap", send(set_cap(A, ks, 3, ETH // 10))["status"] == 1)
refused("spends from its own allowance", pay(A, ks, channel=3, value=2 * ETH // 10), "OverCap")
rc = send(set_cap(A, ks, 2**192 - 1, 5 * ETH))
check("loosening a cap waits the rotation delay", rc["status"] == 1 and A.functions.capOf(2**192 - 1).call() == ETH)
refused("apply before the delay", A.functions.applyCap(2**192 - 1, 5 * ETH), "NotReady")
refused("apply a different value", A.functions.applyCap(2**192 - 1, 6 * ETH), "NoSuchChange")
later(DELAY + 1)
check("anyone applies it after the delay", send(A.functions.applyCap(2**192 - 1, 5 * ETH), stranger)["status"] == 1 and A.functions.capOf(2**192 - 1).call() == 5 * ETH)
m = Web3.keccak(b"permit")
check("ERC-1271 answers no while a default cap is set (a permit would bypass it)",
      A.functions.isValidSignature(m, encode([SIGS], [ks.sigs(A.functions.messageDigest(m).call())])).call() == b"\0" * 4)
send(set_cap(A, ks, 2**192 - 1, 6 * ETH))
nk = new_set(); send(rotate(A, ks, nk)); later(DELAY + 1); send(A.functions.applyRotation(nk.owner, nk.signers))
refused("a pending cap approved by the old set dies with it", A.functions.applyCap(2**192 - 1, 6 * ETH), "NoSuchChange")
ks = nk

print("\n3. send with undo: delayed payments (item 8)")
t = now()
two = [(sink.address, 2 * ETH, b"")]
refused("over the cap, released sooner than the rotation delay: refused", schedule(A, ks, [(sink.address, 6 * ETH, b"")], t + 60), "OverCap")
check("over the cap, scheduled one delay ahead: accepted", send(schedule(A, ks, [(sink.address, 6 * ETH, b"")], t + DELAY + 5))["status"] == 1)
check("within the cap, a short undo window is fine", send(schedule(A, ks, two, t + 120))["status"] == 1)
i1, i2 = 1, 2
refused("release before its time", A.functions.release(i2, two), "NotReady")
refused("release with other calls", A.functions.release(i2, [(stranger, 2 * ETH, b"")]), "NoSuchPayment")
check("undo: every key cancels it", send(A.functions.cancelScheduled(i2, auth(A, ks, CANCEL_SCHEDULED, i2.to_bytes(32, "big"), 9)))["status"] == 1)
later(200)
refused("a cancelled payment cannot be released", A.functions.release(i2, two), "NoSuchPayment")
send(token.functions.mint(A.address, 50))
tx = [(token.address, 0, enc(token, "transfer", [stranger, 50]))]
check("a token transfer goes through schedule()", send(schedule(A, ks, tx, now() + DELAY + 1))["status"] == 1)
later(DELAY + 10)
b = w3.eth.get_balance(sink.address)
check("anyone releases after the time", send(A.functions.release(i1, [(sink.address, 6 * ETH, b"")]), stranger)["status"] == 1 and w3.eth.get_balance(sink.address) - b == 6 * ETH)
check("and the token transfer", send(A.functions.release(3, tx), stranger)["status"] == 1 and token.functions.balanceOf(stranger).call() == 50)
refused("released once only", A.functions.release(i1, [(sink.address, 6 * ETH, b"")]), "NoSuchPayment")
send(schedule(A, ks, [(sink.address, ETH, b"")], now() + DELAY + 1))
nk = new_set(); send(rotate(A, ks, nk)); later(DELAY + 2); send(A.functions.applyRotation(nk.owner, nk.signers))
refused("pitfall 5: a payment the old set scheduled dies at rotation", A.functions.release(4, [(sink.address, ETH, b"")]), "NoSuchPayment")
ks = nk

print("\n4. freeze key (pitfalls 1, 2, 10)")
ks = new_set(); A = account(ks)
fk = PQKey("SLH-DSA-SHA2-128s")
esc = Keyset([PQKey("ML-DSA-65")], [V65])
esc_hash = cfg(A, esc)


def set_freeze(acct, by, key, escape, sig=None, eproof=None, verifier_=VSLH):
    d = acct.functions.freezeSetupDigest(verifier_, Web3.keccak(key.pk), cfg(acct, escape)).call()
    what = sha(encode(["address", "bytes32", "bytes32"], [verifier_, Web3.keccak(key.pk), cfg(acct, escape)]))
    return acct.functions.setFreeze(verifier_, key.pk, sig if sig is not None else key.sign(d), escape.owner, escape.signers,
                                    eproof or escape.sigs(d), auth(acct, by, SET_FREEZE, what, 96))


d0 = A.functions.freezeSetupDigest(VSLH, Web3.keccak(fk.pk), esc_hash).call()
fsig0 = fk.sign(d0)
refused("a freeze key that cannot sign is refused", set_freeze(A, ks, fk, esc, sig=fsig0[:-1] + bytes([fsig0[-1] ^ 1])), "FreezeAuthFailed")
refused("an escape set that cannot sign is refused", set_freeze(A, ks, fk, esc, sig=fsig0, eproof=Keyset(esc.pq, esc.verifiers).sigs(d0)), "ClassicalAuthFailed")
refused("pitfall 4: setting it needs every key (ECDSA alone refused)",
        A.functions.setFreeze(VSLH, fk.pk, fsig0, esc.owner, esc.signers, esc.sigs(d0),
                              (96, 2**40, (*auth(A, ks, SET_FREEZE, Z, 96)[2][:3], []))), "WrongSignatureCount")
send(set_freeze(A, ks, fk, esc, sig=fsig0, eproof=esc.sigs(d0)))
check("first freeze key: also waits the delay", A.functions.freezeKeyHash().call() == Z)
later(DELAY + 1); send(A.functions.applyFreeze(VSLH, Web3.keccak(fk.pk), esc_hash))
check("then it is set", A.functions.freezeKeyHash().call() == Web3.keccak(fk.pk))
signed_before = pay(A, ks, channel=5)
check("control: a payment signed before the freeze is valid", why(signed_before) is None)
seq_before = [A.functions.sequences(c).call() for c in (0, 5)]
fsig = fk.sign(A.functions.freezeDigest().call())
refused("a wrong freeze signature does nothing", A.functions.freeze(fk.pk, fsig[:-1] + bytes([fsig[-1] ^ 1])), "FreezeAuthFailed")
check("ONE freeze-key signature freezes, sent by anyone", send(A.functions.freeze(fk.pk, fsig), stranger)["status"] == 1 and A.functions.frozen().call())
refused("frozen: the pre-signed payment cannot run", signed_before, "IsFrozen")
check("pitfall 10: freezing left the payment sequences alone", [A.functions.sequences(c).call() for c in (0, 5)] == seq_before)
refused("frozen: no new payment", pay(A, ks), "IsFrozen")
refused("frozen: no scheduling", schedule(A, ks, [(sink.address, 1, b"")], now() + DELAY), "IsFrozen")
check("frozen: ERC-1271 answers no", A.functions.isValidSignature(m, encode([SIGS], [ks.sigs(A.functions.messageDigest(m).call())])).call() == b"\0" * 4)
refused("frozen: cannot freeze twice", A.functions.freeze(fk.pk, fsig), "IsFrozen")
other = new_set()
refused("pitfall 1: escape to a set that was not pre-committed", A.functions.escape(other.owner, other.signers, prf(A, other)), "NotEscapeSet")
refused("pitfall 1: the pre-committed set's hash with a forged proof", A.functions.escape(esc.owner, esc.signers, Keyset(esc.pq, esc.verifiers).sigs(A.functions.rotationProofDigest(esc.owner, esc.signers).call())), "ClassicalAuthFailed")
attacker = Keyset([fk], [VSLH])  # the freeze key used as if it were a signer set
refused("pitfall 1: the freeze key cannot propose a rotation", A.functions.proposeRotation(other.owner, other.signers, auth(A, attacker, ROTATE, cfg(A, other), 100), prf(A, other)), "ClassicalAuthFailed")
check("escape to the pre-committed set is immediate", send(A.functions.escape(esc.owner, esc.signers, prf(A, esc)), stranger)["status"] == 1
      and not A.functions.frozen().call() and A.functions.owner().call() == esc.owner)
refused("pitfall 2: the old ECDSA owner and keys no longer authorise", pay(A, ks), "ClassicalAuthFailed")
refused("pitfall 2: nor the payment they signed before", signed_before, "ClassicalAuthFailed")
check("the escape set pays", send(pay(A, esc))["status"] == 1)
refused("the escape commitment is used up", A.functions.freeze(fk.pk, fsig), "FreezeAuthFailed")
refused("escaping twice is impossible", A.functions.escape(esc.owner, esc.signers, prf(A, esc)), "NotFrozen")
esc2 = Keyset([PQKey("ML-DSA-44")], [V44])
rc = send(set_freeze(A, esc, fk, esc2))
check("changing an existing freeze set-up waits the delay", rc["status"] == 1 and A.functions.escapeConfig().call() == Z and A.functions.pendingFreeze().call()[0] != Z)

# unfreeze by the ordinary route: every key + the delay
ks = new_set(); A = account(ks); d0 = A.functions.freezeSetupDigest(VSLH, Web3.keccak(fk.pk), cfg(A, esc)).call()
send(A.functions.setFreeze(VSLH, fk.pk, fk.sign(d0), esc.owner, esc.signers, esc.sigs(d0),
                           auth(A, ks, SET_FREEZE, sha(encode(["address", "bytes32", "bytes32"], [VSLH, Web3.keccak(fk.pk), cfg(A, esc)])), 96)))
later(DELAY + 1); send(A.functions.applyFreeze(VSLH, Web3.keccak(fk.pk), cfg(A, esc)))
send(A.functions.freeze(fk.pk, fk.sign(A.functions.freezeDigest().call())))
nk = new_set()
check("frozen: a rotation to another set still works with every key...", send(rotate(A, ks, nk))["status"] == 1)
refused("...but only after the full delay", A.functions.applyRotation(nk.owner, nk.signers), "RotationNotReady")
later(DELAY + 1)
check("and then unfreezes", send(A.functions.applyRotation(nk.owner, nk.signers))["status"] == 1 and not A.functions.frozen().call())
check("the new set pays", send(pay(A, nk))["status"] == 1)

print("\n5. SSTORE2 key pointer (item 3, pitfall 5)")
store = deploy("KeyStore")
k65 = PQKey("ML-DSA-65")
ptr = store.functions.store(k65.pk).call(); send(store.functions.store(k65.pk))
check("the key is stored as code (STOP byte, then the key)", w3.eth.get_code(ptr) == b"\0" + k65.pk)
KPV = deploy("KeyPointerVerifier", V65).address


class PointerKey:
    def __init__(self, real, pointer, h=None):
        self.scheme, self.real = real.scheme, real
        self.pk = bytes.fromhex(pointer[2:]) + (h or Web3.keccak(real.pk))
        self.sign = real.sign

    @property
    def key_hash(self):
        return Web3.keccak(self.pk)


direct = Keyset([k65], [V65]); direct.set_ecdsa(Keyset([], []).ec)
pointed = Keyset([PointerKey(k65, ptr)], [KPV]); pointed.set_ecdsa(direct.ec)
A1, A2 = account(direct), account(pointed)
g1, g2 = send(pay(A1, direct))["gasUsed"], send(pay(A2, pointed))["gasUsed"]
saved_bytes = len(k65.pk) - 52
check("a payment through the pointer works, and costs less gas", g2 < g1, f"direct {g1}, pointer {g2}, saved {g1 - g2} gas here")
check("calldata saved per payment and ML-DSA-65 signer", saved_bytes == 1900, f"{saved_bytes} bytes = {saved_bytes * 64:,} gas at 5051's 64 gas/byte")
k2 = PQKey("ML-DSA-65"); ptr2 = store.functions.store(k2.pk).call(); send(store.functions.store(k2.pk))
c = (sink.address, ETH, b""); au = auth(A2, pointed, EXECUTE, A2.functions.callHash(c).call())
vv, rr, ss, pq = au[2]
swap = PointerKey(k65, ptr2, Web3.keccak(k65.pk))
refused("another key's pointer under this key's hash is refused", A2.functions.execute(c, (au[0], au[1], (vv, rr, ss, [(swap.pk, pq[0][1])]))), "WrongKey")
kpv = w3.eth.contract(address=KPV, abi=ART["KeyPointerVerifier"]["abi"])
dd = Web3.keccak(b"x")
check("the verifier itself refuses a pointer whose code is another key", not kpv.functions.verify(swap.pk, dd, k65.sign(dd)).call())
check("and a 51-byte key", not kpv.functions.verify(swap.pk[:51], dd, k65.sign(dd)).call())
check("control: the right pointer verifies", kpv.functions.verify(PointerKey(k65, ptr).pk, dd, k65.sign(dd)).call())
nk = Keyset([PQKey("ML-DSA-65")], [V65])
send(rotate(A2, pointed, nk)); later(DELAY + 1); send(A2.functions.applyRotation(nk.owner, nk.signers))
refused("pitfall 5: after rotation the pointer path refuses the old set", pay(A2, pointed), "ClassicalAuthFailed")
mixed = Keyset([PointerKey(k65, ptr)], [KPV]); mixed.set_ecdsa(nk.ec)
refused("even with the new ECDSA key", pay(A2, mixed), "WrongKey")
m = Web3.keccak(b"hello")
check("pitfall 5: and ERC-1271 refuses the old set",
      A2.functions.isValidSignature(m, encode([SIGS], [pointed.sigs(A2.functions.messageDigest(m).call())])).call() == b"\0" * 4)

print("\n6. guardians, k of n (item 6, pitfalls 7 and 8)")
GR = deploy("GuardianRecovery")
ks = new_set(); A = account(ks)
gs = [new_set() for _ in range(3)]
G = [(x.owner, x.signers) for x in gs]
gh = GR.functions.setHash(2, G).call()
gproofs = lambda acct: [x.sigs(GR.functions.setupDigest(acct, gh).call()) for x in gs]
dup = [G[0], (G[1][0], G[0][1])]
refused("pitfall 8: two guardians with the same post-quantum key", GR.functions.setGuardians(2, dup, [gs[0].sigs(Z)] * 2), "DuplicateGuardianKey", frm=stranger)
refused("pitfall 8: or the same ECDSA key", GR.functions.setGuardians(1, [G[0], (G[0][0], G[1][1])], [gs[0].sigs(Z)] * 2), "DuplicateGuardianKey", frm=stranger)
refused("threshold above the number of guardians", GR.functions.setGuardians(4, G, gproofs(stranger)), "BadThreshold", frm=stranger)
send(GR.functions.setGuardians(2, G, gproofs(stranger)), stranger)
check("pitfall 4: a stranger setting guardians only sets its own, never the account's", GR.functions.guardiansHash(A.address).call() == Z)
check("the account sets its guardians through execute (every key)", send(through(A, ks, GR.address, enc(GR, "setGuardians", [2, G, gproofs(A.address)])))["status"] == 1
      and GR.functions.guardiansHash(A.address).call() == gh)
heir = new_set()


def g_recover(acct, who, newk, approvals=None):
    dl = 2**40
    d = GR.functions.recoveryDigest(acct.address, cfg(acct, newk), dl).call()
    return GR.functions.recover(acct.address, 2, G, who, approvals or [gs[i].sigs(d) for i in who], newk.owner, newk.signers, dl, prf(acct, newk))


refused("module not enabled on the account", g_recover(A, [0, 1], heir), "NotRecoveryModule")
refused("pitfall 4: enabling a module needs every key", A.functions.setRecoveryModule(GR.address, True, (98, 2**40, (*auth(A, ks, SET_MODULE, Z, 98)[2][:3], []))), "WrongSignatureCount")
send(set_module(A, ks, GR.address))
refused("one guardian is not enough", g_recover(A, [1], heir), "NotEnoughApprovals")
d = GR.functions.recoveryDigest(A.address, cfg(A, heir), 2**40).call()
refused("the same guardian twice is not two", g_recover(A, [1, 1], heir, [gs[1].sigs(d)] * 2), "NotEnoughApprovals")
refused("a guardian's ECDSA key alone is not an approval", g_recover(A, [0, 1], heir, [gs[0].sigs(d), (*gs[1].ecdsa(d), [])]), "WrongSignatureCount")
rc = send(g_recover(A, [0, 2], heir))
ready = A.functions.recoveryReadyAt().call()
check("two of three guardians propose", rc["status"] == 1 and A.functions.pendingRecovery().call() == cfg(A, heir))
check("pitfall 7: it waits at least 7 days", ready - now() >= 7 * DAY, f"{(ready - now()) / DAY:.2f} days")
refused("their approval cannot be used twice", g_recover(A, [0, 2], heir, [gs[i].sigs(d) for i in (0, 2)]), "ClassicalAuthFailed")
veto = lambda acct, by: acct.functions.cancelRecovery(auth(acct, by, CANCEL_RECOVERY, acct.functions.pendingRecovery().call(), 95))
check("owner veto: the current set cancels it", send(veto(A, ks))["status"] == 1 and A.functions.pendingRecovery().call() == Z)
send(g_recover(A, [1, 2], heir))
nk = new_set(); send(rotate(A, ks, nk)); later(DELAY + 1); send(A.functions.applyRotation(nk.owner, nk.signers))
check("pitfall 7: the veto key changes with the set: a rotation drops the pending recovery", A.functions.pendingRecovery().call() == Z)
refused("and turns the guardians' module off", g_recover(A, [1, 2], heir), "NotRecoveryModule")
send(set_module(A, nk, GR.address)); send(g_recover(A, [1, 2], heir))
refused("pitfall 7: the old set can no longer veto", veto(A, ks), "ClassicalAuthFailed")
check("the new set can", why(veto(A, nk)) is None)
refused("finishing early is refused", A.functions.applyRecovery(heir.owner, heir.signers), "RecoveryNotReady")
later(7 * DAY + 1)
check("after 7 days anyone finishes it", send(A.functions.applyRecovery(heir.owner, heir.signers), stranger)["status"] == 1 and A.functions.owner().call() == heir.owner)
refused("the replaced set is out", pay(A, nk), "ClassicalAuthFailed")
check("the recovered set pays", send(pay(A, heir))["status"] == 1)
rs = new_set()
rd = lambda acct, k, delay: acct.functions.recoveryProofDigest(cfg(acct, k), delay).call()
refused("pitfall 7: a recovery set with a delay under 7 days is refused",
        A.functions.setRecovery(rs.owner, rs.signers, 6 * DAY, auth(A, heir, SET_RECOVERY, sha(encode(["bytes32", "uint256"], [cfg(A, rs), 6 * DAY])), 94), rs.sigs(rd(A, rs, 6 * DAY))), "RecoveryDelayTooShort")

print("\n7. inheritance: dead-man switch (item 7)")
IR = deploy("InheritanceRecovery")
ks = new_set(); A = account(ks); heirs = new_set(); kid = new_set()
hd = IR.functions.setupDigest(A.address, cfg(A, heirs), 30 * DAY).call()
check("the account names its heir set through execute", send(through(A, ks, IR.address, enc(IR, "setHeir", [heirs.owner, heirs.signers, 30 * DAY, heirs.sigs(hd)])))["status"] == 1)
send(set_module(A, ks, IR.address))
refused("an inactivity under 30 days is refused", IR.functions.setHeir(heirs.owner, heirs.signers, 29 * DAY, heirs.sigs(Z)), "InactivityTooShort")


def claim(acct, h=heirs, newk=kid):
    dl = 2**40
    return IR.functions.claim(acct.address, h.owner, h.signers, newk.owner, newk.signers, dl,
                              h.sigs(IR.functions.claimDigest(acct.address, cfg(acct, newk), dl).call()), prf(acct, newk))


refused("while the owner is active the heirs cannot claim", claim(A), "StillActive")
later(31 * DAY)
refused("a set that is not the heir cannot claim", claim(A, h=new_set()), "NotHeir")
check("after 30 idle days the heirs propose a recovery", send(claim(A))["status"] == 1 and A.functions.pendingRecovery().call() == cfg(A, kid))
check("which still waits 7 days", A.functions.recoveryReadyAt().call() - now() >= 7 * DAY)
check("the owner, still alive, cancels it", send(veto(A, ks))["status"] == 1)
refused("and that restarts the clock", claim(A), "StillActive")

print("\n8. pitfall 9: ERC-1271 binds the account; pitfall 6: deprecation never blocks leaving a scheme")
ks = new_set(); A, B = account(ks), account(ks)
sig = encode([SIGS], [ks.sigs(A.functions.messageDigest(m).call())])
check("valid on the account it was made for", A.functions.isValidSignature(m, sig).call().hex() == "1626ba7e")
check("refused on another account with the same keys", B.functions.isValidSignature(m, sig).call() == b"\0" * 4)
old44 = new_set(); A = account(old44); to65 = Keyset([PQKey("ML-DSA-65")], [V65])
send(rotate(A, old44, to65)); later(DELAY + 1)
check("a wallet can always rotate away from a scheme (nothing on chain can block it)", send(A.functions.applyRotation(to65.owner, to65.signers))["status"] == 1)

print("\n9. PQSafeModule (item 10) on a mock Safe")
mod = deploy("PQSafeModule", DELAY)
safe = deploy("MockSafe")
w3.eth.send_transaction({"from": me, "to": safe.address, "value": 5 * ETH})
send(safe.functions.enableModule(mod.address))
sk = Keyset([PQKey("ML-DSA-44"), PQKey("ML-DSA-65")], [V44, V65])
sd = mod.functions.setupDigest(safe.address, sha(encode(["address", "(address,bytes32)[]"], [sk.owner, sk.signers]))).call()
refused("set-up needs proof from every key", safe.functions.adminCall(mod.address, enc(mod, "setup", [sk.owner, sk.signers, Keyset(sk.pq, sk.verifiers).sigs(sd)])), "ClassicalAuthFailed")
check("the Safe sets up its post-quantum signer set", send(safe.functions.adminCall(mod.address, enc(mod, "setup", [sk.owner, sk.signers, sk.sigs(sd)])))["status"] == 1)
refused("pitfall 4: the Safe cannot overwrite it later", safe.functions.adminCall(mod.address, enc(mod, "setup", [sk.owner, sk.signers, sk.sigs(sd)])), "AlreadySetUp")


def sexec(to, value, data, by, deadline=2**40):
    h = mod.functions.callHash(to, value, data).call()
    return mod.functions.exec(safe.address, to, value, data, deadline, by.sigs(mod.functions.digest(safe.address, 1, deadline, h).call()))


b = w3.eth.get_balance(sink.address)
ok = sexec(sink.address, ETH, b"", sk)
check("ECDSA AND every PQ key move the Safe's funds", send(ok, stranger)["status"] == 1 and w3.eth.get_balance(sink.address) - b == ETH)
refused("replay refused", ok, "ClassicalAuthFailed")
h = mod.functions.callHash(sink.address, ETH, b"").call()
dg = mod.functions.digest(safe.address, 1, 2**40, h).call()
refused("ECDSA alone refused", mod.functions.exec(safe.address, sink.address, ETH, b"", 2**40, (*sk.ecdsa(dg), [])), "WrongSignatureCount")
full = sk.sigs(dg)
refused("one PQ signature missing refused", mod.functions.exec(safe.address, sink.address, ETH, b"", 2**40, (*full[:3], full[3][:1])), "WrongSignatureCount")
refused("changed amount refused", mod.functions.exec(safe.address, sink.address, 2 * ETH, b"", 2**40, full), "ClassicalAuthFailed")
other = w3.eth.contract(address=deploy("MockSafe").address, abi=ART["MockSafe"]["abi"])
refused("a Safe that never set up cannot be used", mod.functions.exec(other.address, sink.address, 0, b"", 2**40, full), "NotSetUp")
nk = Keyset([PQKey("ML-DSA-65")], [V65])
nh = sha(encode(["address", "(address,bytes32)[]"], [nk.owner, nk.signers]))
rp = lambda: nk.sigs(mod.functions.rotationProofDigest(safe.address, nh).call())
srot = lambda by: mod.functions.proposeRotation(safe.address, nk.owner, nk.signers, 2**40, by.sigs(mod.functions.digest(safe.address, 2, 2**40, nh).call()), rp())
refused("pitfall 4: the new set cannot propose itself", srot(nk), "WrongSignatureCount")
check("the current set proposes a rotation", send(srot(sk))["status"] == 1)
refused("applied only after the delay", mod.functions.applyRotation(safe.address, nk.owner, nk.signers), "RotationNotReady")
later(DELAY + 1)
send(mod.functions.applyRotation(safe.address, nk.owner, nk.signers))
refused("pitfall 2/5: the old set is out", sexec(sink.address, ETH, b"", sk), "WrongSignatureCount")
check("the new set moves funds", send(sexec(sink.address, ETH, b"", nk))["status"] == 1)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
