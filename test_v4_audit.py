"""Regression tests for the 2026-12-22 audit of HybridAccountV4 (issues #25 to #34, and A11).

Every check is an attack or a rule that failed before the fixes. Real contract bytecode, real ECDSA and
ML-DSA signatures. ML-DSA-65 stands in for the SLH-DSA freeze key: the contract path is the same.
"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "test_v4.py"), encoding="utf-8").read()
exec(SRC[:SRC.index('print("\\n1. V4 basics")')])  # the V4 harness: deploy, account, pay, check
VSLH = V65
exec(re.search(r"^def set_freeze\(.*?(?=^\S)", SRC, re.S | re.M).group(0))
import solcx
ANY = 2**192 - 1  # DEFAULT_CHANNEL
UOP = ANY - 1     # USEROP_CHANNEL
fkey = lambda: PQKey("ML-DSA-65")
bal = lambda a: w3.eth.get_balance(a)
ok = lambda fn, frm=None: why(fn, frm) is None and send(fn, frm)["status"] == 1
escape = lambda acct, k: acct.functions.escape(k.owner, k.signers, prf(acct, k))
freeze = lambda acct, k: acct.functions.freeze(k.pk, k.sign(acct.functions.freezeDigest().call()))
apply_rot = lambda acct, n: acct.functions.applyRotation(n.owner, n.signers)
apply_rec = lambda acct, n: acct.functions.applyRecovery(n.owner, n.signers)
apply_frz = lambda acct, k, e: acct.functions.applyFreeze(VSLH, Web3.keccak(k.pk), cfg(acct, e))


def section(t):
    print("\n" + t)


def guarded(name, f):
    """An attack test must report a failure, not stop the run, on code without the fix."""
    try:
        f()
    except Exception as e:
        check(name + ": ran to the end", False, f"{type(e).__name__} {str(e)[:120]}")


def freeze_set_up(acct, by, k, e):
    send(set_freeze(acct, by, k, e))
    if acct.functions.pendingFreeze().call()[0] != Z:
        later(DELAY + 1); send(apply_frz(acct, k, e))
    assert acct.functions.freezeKeyHash().call() == Web3.keccak(k.pk)


def change_keys(acct, by, n, channel=100):
    send(rotate(acct, by, n, channel)); later(DELAY + 1); send(apply_rot(acct, n))
    assert acct.functions.owner().call() == n.owner


def set_rec(acct, by, rs, delay=7 * DAY):
    c = cfg(acct, rs)
    return acct.functions.setRecovery(rs.owner, rs.signers, delay, auth(acct, by, SET_RECOVERY, sha(encode(["bytes32", "uint256"], [c, delay])), 94),
                                      rs.sigs(acct.functions.recoveryProofDigest(c, delay).call()))


def prop_rec(acct, rs, new):
    dl = 2**40
    d = acct.functions.digest(RECOVER, 0, acct.functions.recoverySequence().call(), dl, cfg(acct, new)).call()
    return acct.functions.proposeRecovery(rs.owner, rs.signers, new.owner, new.signers, dl, rs.sigs(d), prf(acct, new))


def a1():
    section("A1 (#25) a first freeze set-up cannot skip the rotation delay")
    ks, thief, k = new_set(), new_set(), fkey(); A = account(ks)
    check("a first set-up is only proposed", ok(set_freeze(A, ks, k, thief)) and A.functions.freezeKeyHash().call() == Z)
    refused("the new freeze key does nothing yet", freeze(A, k), "NoFreezeKey")
    refused("and cannot be applied early", apply_frz(A, k, thief), "NotReady")
    check("the owner still pays", ok(pay(A, ks)))
    n = new_set(); send(rotate(A, ks, n)); later(DELAY + 1); send(apply_rot(A, n))
    refused("a key change by the owner voids the proposal", apply_frz(A, k, thief), "NoSuchChange")


def a2():
    section("A2 (#26) channel caps never add to the default cap")
    ks = new_set(); A = account(ks, fund=20 * ETH); send(set_cap(A, ks, ANY, ETH)); b0 = bal(sink.address)
    send(pay(A, ks, value=ETH)); left = []
    for ch in range(1, 5):
        send(set_cap(A, ks, ch, ETH, by_channel=ch)); left.append(why(pay(A, ks, channel=ch, value=ETH // 10)))
    check("no channel pays once the default allowance is used", left == ["OverCap"] * 4 and bal(sink.address) - b0 == ETH, left)
    later(DAY + 1); send(set_cap(A, ks, 9, ETH // 10))
    refused("a channel cap still limits its own channel", pay(A, ks, channel=9, value=ETH // 5), "OverCap")
    check("within both it pays", ok(pay(A, ks, channel=9, value=ETH // 10)))
    check("and both allowances went down", abs(A.functions.available(0).call() - 9 * ETH // 10) < ETH // 1000 and A.functions.available(9).call() < ETH // 1000)
    refused("a batch cannot pass the default either", batch(A, ks, [(sink.address, ETH // 2, b""), (sink.address, ETH // 2, b"")]), "OverCap")
    B_ = account(ks); send(set_cap(B_, ks, 3, ETH))
    check("a channel cap without a default limits only that channel", why(pay(B_, ks, channel=3, value=2 * ETH)) == "OverCap" and ok(pay(B_, ks, channel=4, value=2 * ETH)))


def a3():
    section("A3 (#27) a leaked freeze key can be removed")
    ks, k, e = new_set(), fkey(), new_set(); A = account(ks); freeze_set_up(A, ks, k, e); send(freeze(A, k))
    k2, e2 = fkey(), new_set()
    check("the owner proposes a new freeze key while frozen", ok(set_freeze(A, ks, k2, e2)))
    refused("not before the delay", apply_frz(A, k2, e2), "NotReady")
    later(DELAY + 1)
    check("applies it while frozen", ok(apply_frz(A, k2, e2), stranger) and A.functions.frozen().call())
    refused("the wallet still pays nothing", pay(A, ks), "IsFrozen")
    n = new_set(); change_keys(A, ks, n)
    refused("the leaked key cannot freeze again", freeze(A, k), "FreezeAuthFailed")
    check("the new keys pay", ok(pay(A, n)))
    off = sha(encode(["address", "bytes32", "bytes32"], ["0x" + "00" * 20, Z, Z])); none = "0x" + "00" * 20
    send(freeze(A, k2))
    check("removal without a replacement is possible too", ok(A.functions.setFreeze(none, b"", b"", none, [], (0, Z, Z, []), auth(A, n, SET_FREEZE, off, 96))))
    later(DELAY + 1); send(A.functions.applyFreeze(none, Z, Z)); check("no freeze key is left", A.functions.freezeKeyHash().call() == Z)


def a4():
    section("A4 (#28) a change of keys turns recovery and modules off")
    GR = deploy("GuardianRecovery")
    for route in ("escape", "rotation", "recovery"):
        ks, back, n, k = new_set(), new_set(), new_set(), fkey(); A = account(ks)
        if route == "escape": freeze_set_up(A, ks, k, n)
        send(set_rec(A, ks, back)); send(set_module(A, ks, GR.address))
        if route == "escape": send(freeze(A, k)); send(escape(A, n))
        elif route == "rotation": change_keys(A, ks, n)
        else: send(prop_rec(A, back, n)); later(7 * DAY + 1); send(apply_rec(A, n))
        refused(f"{route}: the old recovery set is refused", prop_rec(A, back, new_set()), "NotRecoverySet")
        check(f"{route}: the old module is off", not A.functions.recoveryModules(GR.address).call())
        check(f"{route}: the new keys turn recovery on again", ok(set_rec(A, n, new_set())) and ok(set_module(A, n, GR.address)) and A.functions.recoveryModules(GR.address).call())
    ks, k = new_set(), fkey(); A = account(ks); freeze_set_up(A, ks, k, new_set()); send(freeze(A, k))
    refused("frozen: no new recovery set", set_rec(A, ks, new_set()), "IsFrozen")
    refused("frozen: no new module", set_module(A, ks, GR.address), "IsFrozen")


def a5():
    section("A5 (#29) the ERC-4337 gas prepayment counts against the cap")
    code = ("pragma solidity ^0.8.30; interface A{struct P{address a;uint256 b;bytes c;bytes d;bytes32 e;uint256 f;bytes32 g;bytes h;bytes i;}"
            "function validateUserOp(P calldata,bytes32,uint256) external returns(uint256);} contract EP{ uint256 public last; receive() external payable{}"
            "function go(address w,A.P calldata p,bytes32 h,uint256 m) external { last=A(w).validateUserOp(p,h,m); } }")
    o = solcx.compile_source(code, output_values=["abi", "bin"], evm_version="cancun")["<stdin>:EP"]
    ART["EP"] = {"abi": o["abi"], "evm": {"bytecode": {"object": o["bin"]}}}; ep = deploy("EP"); ks = new_set()
    A = deploy("HybridAccountV4", ks.owner, ks.signers, DELAY, ep.address, ks.sigs(setup_digest(ks, DELAY, ep.address)))
    w3.eth.send_transaction({"from": me, "to": A.address, "value": 20 * ETH})

    def go(amount, tag):
        h = Web3.keccak(tag); b0 = bal(ep.address)
        op = (A.address, 0, b"", b"", Z, 0, Z, b"", encode([SIGS], [ks.sigs(A.functions.userOpDigest(h).call())]))
        send(ep.functions.go(A.address, op, h, amount)); return ep.functions.last().call(), bal(ep.address) - b0
    check("no cap: the prepayment is paid", go(2 * ETH, b"0") == (0, 2 * ETH))
    send(set_cap(A, ks, ANY, ETH))
    check("over the cap: refused, nothing is sent", go(9 * ETH, b"1") == (1, 0))
    check("inside the cap: paid", go(ETH // 2, b"2") == (0, ETH // 2))
    check("and it used the allowance", abs(A.functions.available(0).call() - ETH // 2) < ETH // 1000)


def a6():
    section("A6 (#30) an active owner voids an inheritance claim")
    IR = deploy("InheritanceRecovery")
    for active in (True, False):
        ks, heirs, kid = new_set(), new_set(), new_set(); A = account(ks)
        hd = IR.functions.setupDigest(A.address, cfg(A, heirs), 30 * DAY).call()
        send(through(A, ks, IR.address, enc(IR, "setHeir", [heirs.owner, heirs.signers, 30 * DAY, heirs.sigs(hd)]))); send(set_module(A, ks, IR.address)); later(31 * DAY)
        send(IR.functions.claim(A.address, heirs.owner, heirs.signers, kid.owner, kid.signers, 2**40, heirs.sigs(IR.functions.claimDigest(A.address, cfg(A, kid), 2**40).call()), prf(A, kid)))
        later(DAY)
        if active: send(pay(A, ks, value=1))
        later(7 * DAY)
        if active: refused("the owner paid after the claim: it is void", apply_rec(A, kid), "NoSuchRecovery")
        else: check("the owner stayed away: the heirs finish", ok(apply_rec(A, kid), stranger))
    ks, back, n = new_set(), new_set(), new_set(); A = account(ks); send(set_rec(A, ks, back)); send(prop_rec(A, back, n)); send(pay(A, ks, value=1)); later(7 * DAY + 1)
    check("a payment does NOT void the recovery set's proposal (stolen keys could use that)", ok(apply_rec(A, n)))


def a8():
    section("A8 (#32) a channel set to unlimited earlier follows a later default cap")
    ks = new_set(); A = account(ks); send(set_cap(A, ks, 5, 2**256 - 1)); send(set_cap(A, ks, ANY, ETH))
    refused("5 XDC on that channel", pay(A, ks, channel=5, value=5 * ETH), "OverCap")
    check("1 XDC is fine", ok(pay(A, ks, channel=5, value=ETH)))


def a9():
    section("A9 (#33) proposals expire 14 days after they are ready")
    ks, n, back = new_set(), new_set(), new_set(); A = account(ks); send(set_cap(A, ks, ANY, ETH)); k, e = fkey(), new_set()
    send(rotate(A, ks, n)); send(set_cap(A, ks, ANY, 5 * ETH)); send(set_freeze(A, ks, k, e)); send(set_rec(A, ks, back)); send(prop_rec(A, back, n))
    later(14 * DAY + DELAY - 60)
    check("until then they can be applied", all(why(f) is None for f in (apply_rot(A, n), A.functions.applyCap(ANY, 5 * ETH), apply_frz(A, k, e), apply_rec(A, n))))
    later(120)
    refused("a rotation, afterwards", apply_rot(A, n), "ProposalExpired", frm=stranger)
    refused("a looser cap", A.functions.applyCap(ANY, 5 * ETH), "ProposalExpired")
    refused("a freeze set-up", apply_frz(A, k, e), "ProposalExpired")
    later(7 * DAY)
    refused("a recovery", apply_rec(A, n), "ProposalExpired")
    check("a new proposal works", ok(rotate(A, ks, n)))


def a10():
    section("A10 (#34) the rotation delay has limits")
    def tried(d):
        try: account(new_set(), delay=d, fund=0); return True
        except Exception: return False
    check("0, 59 minutes and 31 days are refused", [tried(d) for d in (0, 3599, 31 * DAY)] == [False] * 3)
    check("1 hour and 30 days are accepted", tried(3600) and tried(30 * DAY))


def a11():
    section("A11 a thief's freeze key and escape set do not survive the owner's key change")
    ks, thief, n, k = new_set(), new_set(), new_set(), fkey(); A = account(ks); freeze_set_up(A, ks, k, thief); change_keys(A, ks, n)
    send(freeze(A, k)) if why(freeze(A, k)) is None else None
    e = why(escape(A, thief))
    check("the old escape set cannot take the wallet", e in ("NotEscapeSet", "NotFrozen"), e or "ESCAPED: the thief owns the wallet")


for t in (a1, a2, a3, a4, a5, a6, a8, a9, a10, a11):
    guarded(t.__name__, t)
print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
