"""HybridAccountV3: optional recovery (issue #6) and one key in two wallets (issue #10)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "test_hybrid_v3.py"), encoding="utf-8").read()
exec(SRC[:SRC.index('print("\\n1. every scheme')])  # the V3 harness: deploy, account, pay, check
import hashlib
sha = lambda b: hashlib.sha256(b).digest()
WEEK = 7 * 86400
NONE = (0, Z, Z, [])


def forward(s):
    tester.time_travel(w3.eth.get_block("latest")["timestamp"] + s); tester.mine_block()


class W:
    """One wallet and the calls about its recovery."""
    def __init__(self, ks):
        self.a, self.f = account(ks), None
        self.f = self.a.functions

    def cfg(self, k):
        return self.f.configHash(k.owner, k.signers).call()

    def on(self, by, rec, delay=WEEK, proof=None):
        c = self.cfg(rec)
        return self.f.setRecovery(rec.owner, rec.signers, delay, auth(self.a, by, SET_RECOVERY, sha(encode(["bytes32", "uint256"], [c, delay])), 9),
                                  proof or rec.sigs(self.f.recoveryProofDigest(c, delay).call()))

    def off(self, by):
        return self.f.setRecovery(NO_ENTRYPOINT, [], 0, auth(self.a, by, SET_RECOVERY, sha(encode(["bytes32", "uint256"], [Z, 0])), 9), NONE)

    def propose(self, rec, new, signer=None, proof=None, deadline=2**40, seq=None):
        seq = self.f.recoverySequence().call() if seq is None else seq
        d = self.f.digest(RECOVER, 0, seq, deadline, self.cfg(new)).call()
        return self.f.proposeRecovery(rec.owner, rec.signers, new.owner, new.signers, deadline, (signer or rec).sigs(d),
                                      proof or new.sigs(self.f.rotationProofDigest(new.owner, new.signers).call()))

    def stop(self, by):
        return self.f.cancelRecovery(auth(self.a, by, CANCEL_RECOVERY, self.f.pendingRecovery().call(), 9))

    def apply(self, new):
        return self.f.applyRecovery(new.owner, new.signers)


ok = lambda name, fn: check(name, (e := why(fn)) is None and send(fn)["status"] == 1, e)
new65 = lambda: Keyset([PQKey("ML-DSA-65")], [V65])
new44 = lambda: Keyset([PQKey("ML-DSA-44")], [V44])  # another scheme and verifier
old, rec, new, thief = new65(), new44(), new65(), new65()

print("\n#6 recovery is off until the owner turns it on")
size = len(ART["HybridAccountV3"]["evm"]["deployedBytecode"]["object"]) // 2
check("runtime fits the 24,576-byte limit", size <= 24576, f"{size} bytes")
w = W(old)
refused("nobody can recover while it is off", w.propose(rec, new), "NotRecoverySet")
refused("the recovery set cannot turn itself on", w.on(rec, rec), "ClassicalAuthFailed")
refused("a wait under 7 days is refused", w.on(old, rec, WEEK - 1), "RecoveryDelayTooShort")
broken = Keyset([PQKey("ML-DSA-65")], [V65_WRONG])
refused("a recovery set that cannot verify is refused", w.on(old, broken), "QuantumAuthFailed")
refused("and one without its own proof", w.on(old, rec, proof=thief.sigs(Z)), "ClassicalAuthFailed")
ok("the owner turns it on", w.on(old, rec))

print("\nlost keys: the recovery set takes over after the wait")
refused("a stranger cannot propose", w.propose(thief, thief), "NotRecoverySet")
refused("nor with the right set and wrong signatures", w.propose(rec, new, signer=thief), "ClassicalAuthFailed")
half = rec.sigs(w.f.digest(RECOVER, 0, 0, 2**40, w.cfg(new)).call())
P = new.sigs(w.f.rotationProofDigest(new.owner, new.signers).call())
refused("ECDSA of the recovery set alone is not enough", w.f.proposeRecovery(rec.owner, rec.signers, new.owner, new.signers, 2**40, (*half[:3], []), P), "WrongSignatureCount")
refused("new keys must prove that they work", w.propose(rec, new, proof=thief.sigs(Z)), "ClassicalAuthFailed")
refused("the recovery set cannot pay", pay(w.a, rec), "ClassicalAuthFailed")
first = w.propose(rec, new)
ok("the recovery set proposes new keys", first)
refused("the same proposal cannot be sent twice", first, "ClassicalAuthFailed")
refused("not before the wait is over", w.apply(new), "RecoveryNotReady")
ok("the owner can still pay during the wait", pay(w.a, old))
forward(WEEK - 100)
refused("still not 100 seconds before the end", w.apply(new), "RecoveryNotReady")
forward(200)
refused("only the proposed keys", w.apply(thief), "NoSuchRecovery")
ok("anyone can finish it", w.apply(new))
ok("the new keys pay", pay(w.a, new))
refused("the old keys do not", pay(w.a, old), "ClassicalAuthFailed")
check("recovery stays available for the new keys", w.f.recoveryConfig().call() == w.cfg(rec))

print("\nstolen recovery keys: the owner stops it")
w = W(old); send(w.on(old, rec)); bad = w.propose(rec, thief); send(bad)
refused("the thief cannot cancel for the owner", w.stop(rec), "ClassicalAuthFailed")
ok("the owner cancels", w.stop(old))
forward(WEEK + 10)
refused("a cancelled recovery cannot finish", w.apply(thief), "NoSuchRecovery")
refused("nor be sent again", bad, "ClassicalAuthFailed")
send(w.propose(rec, thief))
ok("the owner turns recovery off", w.off(old))
forward(WEEK + 10)
refused("which also drops a waiting one", w.apply(thief), "NoSuchRecovery")
refused("and ends the recovery set", w.propose(rec, thief), "NotRecoverySet")

print("\nrotation and recovery together")
w = W(old); send(w.on(old, rec)); send(w.propose(rec, thief))
nxt = new65(); cf = w.cfg(nxt)
send(w.f.proposeRotation(nxt.owner, nxt.signers, auth(w.a, old, ROTATE, cf, 100), nxt.sigs(w.f.rotationProofDigest(nxt.owner, nxt.signers).call())))
forward(DELAY + 10)
ok("a normal key change finishes first", w.f.applyRotation(nxt.owner, nxt.signers))
forward(WEEK)
refused("and drops the waiting recovery", w.apply(thief), "NoSuchRecovery")

print("\nbroken verifier: the reason for a recovery set with another scheme")
w = W(old); send(w.on(old, rec))
check("control: the wallet works", why(pay(w.a, old)) is None)
from eth.vm.computation import BaseComputation
KEY = (0x0113).to_bytes(20, "big")


def swap(fn):
    todo, was = [BaseComputation], []
    while todo:
        c = todo.pop(); todo += c.__subclasses__()
        if c.__dict__.get("_precompiles") and KEY in c._precompiles:
            was.append(c._precompiles[KEY]); c._precompiles = {**c._precompiles, KEY: fn}
    return was[0]


def no(comp):
    comp.consume_gas(16_000, reason="broken"); comp.output = b"\0" * 32
    return comp


real = swap(no)
refused("ML-DSA-65 stops working: the owner is locked out", pay(w.a, old), "QuantumAuthFailed")
safe = new44()
ok("the ML-DSA-44 recovery set proposes", w.propose(rec, safe))
forward(WEEK + 10)
ok("and the funds are free again", w.apply(safe))
ok("paid with the new keys", pay(w.a, safe))
swap(real)

print("\n#10 one post-quantum key in two wallets")
k = PQKey("ML-DSA-65")
o1, o2 = Keyset([k], [V65]), Keyset([k], [V65])
w1, w2 = W(o1), W(o2)
ok("wallet 1 pays", pay(w1.a, o1)); ok("wallet 2 pays", pay(w2.a, o2))
c = (sink.address, 10**18, b"")
a1 = auth(w1.a, o1, EXECUTE, w1.f.callHash(c).call(), 3)
check("control: valid in wallet 1", why(w1.f.execute(c, a1)) is None)
refused("a signature for wallet 1 is refused by wallet 2", w2.f.execute(c, a1), "ClassicalAuthFailed")
same1, same2 = account(o1), account(o1)
a1 = auth(same1, o1, EXECUTE, same1.functions.callHash(c).call(), 3)
refused("also when both wallets have the same owner", same2.functions.execute(c, a1), "ClassicalAuthFailed")
n1 = new65(); cf = w1.cfg(n1)
send(w1.f.proposeRotation(n1.owner, n1.signers, auth(w1.a, o1, ROTATE, cf, 100), n1.sigs(w1.f.rotationProofDigest(n1.owner, n1.signers).call())))
forward(DELAY + 10); send(w1.f.applyRotation(n1.owner, n1.signers))
refused("wallet 1 no longer takes the shared key", pay(w1.a, o1), "ClassicalAuthFailed")
ok("wallet 2 still does", pay(w2.a, o2))
third = Keyset([k], [V65])
ok("and a new wallet can still start with it", pay(W(third).a, third))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
