"""VerifyingPaymaster and HybridAccountV4 through the official ERC-4337 v0.7.0 EntryPoint.

    git clone --depth 1 -b v0.7.0 https://github.com/eth-infinitism/account-abstraction aa
    git clone --depth 1 -b v5.0.2 https://github.com/OpenZeppelin/openzeppelin-contracts oz
    AA_DIR=aa OZ_DIR=oz python test_paymaster.py
"""
import hashlib, os, sys, warnings
warnings.filterwarnings("ignore", message="The log with transaction hash")
import pq_precompiles
pq_precompiles.install()
import solcx
from eth_abi import encode
from eth_keys import keys as ek
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from hybrid_v3 import *
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
if not (os.environ.get("AA_DIR") and os.environ.get("OZ_DIR")):
    sys.exit(__doc__)
AA, OZ = (os.path.abspath(os.environ[k]) for k in ("AA_DIR", "OZ_DIR"))
ART = compile_all(HERE, ["HybridAccountV4.sol", "VerifyingPaymaster.sol", "PQVerifiers.sol", "HybridAccountV2Helpers.sol"])
out = solcx.compile_standard({
    "language": "Solidity",
    "sources": {"aa/core/EntryPoint.sol": {"urls": [f"{AA}/contracts/core/EntryPoint.sol"]}},
    "settings": {"remappings": [f"aa/={AA}/contracts/", f"@openzeppelin/contracts/={OZ}/contracts/"],
                 "optimizer": {"enabled": True, "runs": 200}, "viaIR": True, "evmVersion": "cancun",
                 "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}}, allow_paths=f"{AA},{OZ}")
ART["EntryPoint"] = out["contracts"]["aa/core/EntryPoint.sol"]["EntryPoint"]
w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(
    genesis_parameters=PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})))))
me, stranger = w3.eth.accounts[:2]
PASS, FAIL = [], []
SIGS = "(uint8,bytes32,bytes32,(bytes,bytes)[])"
ETH = 10**18
sha = lambda b: hashlib.sha256(b).digest()


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{'  ' + str(detail) if detail != '' else ''}")


def run(tx, frm=None):
    return w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction({"from": frm or me, "gas": 25_000_000, **tx}))


def deploy(name, *args):
    a = ART[name]
    r = run({"data": w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"]).constructor(*args).data_in_transaction})
    assert r.status == 1, name
    return w3.eth.contract(address=r.contractAddress, abi=a["abi"])


def error(call):
    try:
        call()
        return ""
    except Exception as e:
        t = str(e)
        for a in ART.values():
            for x in a["abi"]:
                if x["type"] == "error":
                    sel = Web3.keccak(text=f"{x['name']}({','.join(i['type'] for i in x['inputs'])})")[:4]
                    if repr(bytes(sel))[2:-1] in t:
                        return x["name"] + " " + t
        return t


ep = deploy("EntryPoint")
run({"to": ep.address, "value": 10**19})
sink = deploy("Sink")
a_, n_, s_ = SCHEMES["ML-DSA-44"]
V44 = deploy("PrecompileVerifier", "ML-DSA-44", Web3.to_checksum_address("0x%040x" % a_), n_, s_, PK_SIG_MSG, 0).address
sponsor = ek.PrivateKey(os.urandom(32))
pm = deploy("VerifyingPaymaster", ep.address, me, sponsor.public_key.to_checksum_address())
run(pm.functions.deposit().build_transaction({"from": me, "value": 5 * ETH, "gas": 10**6}))


def wallet(ks, fund=0):
    cfg = sha(encode(["address", "(address,bytes32)[]"], [ks.owner, ks.signers]))
    d = sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"], [sha(b"XDC-HybridAccount-v4-setup"), w3.eth.chain_id, cfg, 3600, ep.address]))
    a = deploy("HybridAccountV4", ks.owner, ks.signers, 3600, ep.address, ks.sigs(d))
    if fund:
        run({"to": a.address, "value": fund})
    return a


def ecdsa(k, h):
    s = k.sign_msg_hash(h)
    r, ss, v = s.r, s.s, s.v
    if ss > ORDER // 2:
        ss, v = ORDER - ss, 1 - v
    return r.to_bytes(32, "big") + ss.to_bytes(32, "big") + bytes([v + 27])


def userop(a, ks, calls, until=2**40, after=0, signer=None, tamper=None):
    data = a.encode_abi("executeUserOp", [calls])
    gas = lambda x, y: x.to_bytes(16, "big") + y.to_bytes(16, "big")
    head = bytes.fromhex(pm.address[2:]) + gas(300_000, 0) + until.to_bytes(6, "big") + after.to_bytes(6, "big")
    op = [a.address, ep.functions.getNonce(a.address, 0).call(), b"", bytes.fromhex(data[2:]), gas(3_000_000, 1_000_000), 100_000, gas(10**9, 10**10), head + b"\0" * 65, b""]
    op[7] = head + ecdsa(signer or sponsor, pm.functions.getHash(tuple(op), until, after).call())
    if tamper:
        tamper(op)
    op[8] = encode([SIGS], [ks.sigs(a.functions.userOpDigest(ep.functions.getUserOpHash(tuple(op)).call()).call())])
    return op


handle = lambda *ops: ep.functions.handleOps([tuple(o) for o in ops], stranger)
simulate = lambda *ops: error(lambda: handle(*ops).call({"from": me, "gas": 40_000_000}))
submit = lambda *ops: run(handle(*ops).build_transaction({"from": me, "gas": 40_000_000}))
bal = w3.eth.get_balance

print("\n1. the paymaster pays the gas of operations its signer approved")
ks = Keyset([PQKey("ML-DSA-44")], [V44])
a = wallet(ks)
dep0 = ep.functions.balanceOf(pm.address).call()
r = submit(userop(a, ks, [(sink.address, 0, b"")]))
ev = ep.events.UserOperationEvent().process_receipt(r)
check("a wallet with no XDC at all makes an operation", r.status == 1 and ev[0].args.success and ev[0].args.paymaster == pm.address and bal(a.address) == 0)
check("the gas came from the paymaster's deposit", ep.functions.balanceOf(pm.address).call() < dep0)
check("another sponsor key is refused (AA34)", "AA34" in simulate(userop(a, ks, [(sink.address, 0, b"")], signer=ek.PrivateKey(os.urandom(32)))))


def swap_calldata(op):
    op[3] = bytes.fromhex(a.encode_abi("executeUserOp", [[(stranger, 0, b"")]])[2:])


check("calls changed after the sponsor signed are refused (AA34)", "AA34" in simulate(userop(a, ks, [(sink.address, 0, b"")], tamper=swap_calldata)))
now = w3.eth.get_block("latest")["timestamp"]
check("an expired approval is refused (AA32)", "AA32" in simulate(userop(a, ks, [(sink.address, 0, b"")], until=now - 1)))
check("an approval not yet valid is refused (AA32)", "AA32" in simulate(userop(a, ks, [(sink.address, 0, b"")], after=now + 3600)))


def short(op):
    op[7] = op[7][:100]


check("malformed paymaster data is refused", simulate(userop(a, ks, [(sink.address, 0, b"")], tamper=short)) != "")
op = userop(a, ks, [(sink.address, 0, b"")])
other = Keyset([PQKey("ML-DSA-44")], [V44])
op[8] = encode([SIGS], [other.sigs(a.functions.userOpDigest(ep.functions.getUserOpHash(tuple(op)).call()).call())])
check("the sponsor cannot sign for the account: the account's keys still decide (AA24)", "AA24" in simulate(op))
check("only the EntryPoint may call validatePaymasterUserOp", "NotEntryPoint" in error(lambda: pm.functions.validatePaymasterUserOp(tuple(op), b"\0" * 32, 0).call({"from": stranger})))
check("only the owner may withdraw the deposit", "NotOwner" in error(lambda: pm.functions.withdrawTo(stranger, 1).call({"from": stranger})))
b = bal(stranger)
run(pm.functions.withdrawTo(stranger, ETH).build_transaction({"from": me, "gas": 10**6}))
check("the owner withdraws", bal(stranger) - b == ETH)

print("\n2. HybridAccountV4 rules hold on the ERC-4337 path")
SET_CAP, SET_FREEZE = 11, 14
ks = Keyset([PQKey("ML-DSA-44")], [V44]); a = wallet(ks, fund=10 * ETH)
check("control: 2 XDC through an operation", submit(userop(a, ks, [(sink.address, 2 * ETH, b"")])).status == 1)
c_ = sha(encode(["uint192", "uint256"], [2**192 - 1, ETH]))
run(a.functions.setCap(2**192 - 1, ETH, auth(a, ks, SET_CAP, c_, 99)).build_transaction({"from": me, "gas": 10**7}))
b = bal(sink.address)
r = submit(userop(a, ks, [(sink.address, 2 * ETH, b"")]))
check("over the default cap, the operation's calls fail (USEROP_CHANNEL)", r.status == 1 and not ep.events.UserOperationEvent().process_receipt(r)[0].args.success and bal(sink.address) == b)
check("within the cap it pays", submit(userop(a, ks, [(sink.address, ETH // 2, b"")])).status == 1 and bal(sink.address) - b == ETH // 2)
fk = PQKey("SLH-DSA-SHA2-128s")
a_s, n_s, s_s = SCHEMES["SLH-DSA-SHA2-128s"]
VSLH = deploy("PrecompileVerifier", "SLH", Web3.to_checksum_address("0x%040x" % a_s), n_s, s_s, PK_SIG_MSG, 0).address
esc = Keyset([PQKey("ML-DSA-44")], [V44])
ecfg = a.functions.configHash(esc.owner, esc.signers).call()
d = a.functions.freezeSetupDigest(VSLH, Web3.keccak(fk.pk), ecfg).call()
what = sha(encode(["address", "bytes32", "bytes32"], [VSLH, Web3.keccak(fk.pk), ecfg]))
run(a.functions.setFreeze(VSLH, fk.pk, fk.sign(d), esc.owner, esc.signers, esc.sigs(d), auth(a, ks, SET_FREEZE, what, 96)).build_transaction({"from": me, "gas": 2 * 10**7}))
w3.provider.ethereum_tester.time_travel(w3.eth.get_block("latest")["timestamp"] + a.functions.rotationDelay().call() + 1)
run(a.functions.applyFreeze(VSLH, Web3.keccak(fk.pk), ecfg).build_transaction({"from": me, "gas": 10**7}))
run(a.functions.freeze(fk.pk, fk.sign(a.functions.freezeDigest().call())).build_transaction({"from": stranger, "gas": 10**7}), stranger)
check("frozen: the account refuses every operation (AA24)", "AA24" in simulate(userop(a, ks, [(sink.address, 1, b"")])))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
