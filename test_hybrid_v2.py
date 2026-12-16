"""HybridAccountV2 acceptance suite: the adapted features, and the v1 defects closed."""
import json, sys, solcx
from eth_keys import keys
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from web3.logs import DISCARD

import os
HERE = os.path.dirname(os.path.abspath(__file__))
V2 = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "HybridAccountV2.sol")
HELPERS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "HybridAccountV2Helpers.sol")

solcx.set_solc_version("0.8.30")
c = solcx.compile_standard({
    "language": "Solidity",
    "sources": {"V2.sol": {"urls": [V2]}, "H.sol": {"urls": [HELPERS]}},
    "settings": {"optimizer": {"enabled": True, "runs": 200}, "viaIR": True,
                 "evmVersion": "cancun",
                 "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}},
}, allow_paths=os.path.dirname(V2) + "," + os.path.dirname(HELPERS))
ART = {n: v for f in c["contracts"] for n, v in c["contracts"][f].items()}

g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=g))))
me = w3.eth.accounts[0]
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}{'  ' + detail if detail else ''}")


def raw(runtime_hex):
    rt = bytes.fromhex(runtime_hex)
    init = bytes.fromhex("61" + f"{len(rt):04x}" + "80600a3d393df3") + rt
    h = w3.eth.send_transaction({"from": me, "data": "0x" + init.hex(), "gas": 3_000_000})
    return w3.eth.wait_for_transaction_receipt(h)["contractAddress"]


def deploy(name, *args, value=0):
    a = ART[name]
    C = w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"])
    h = C.constructor(*args).transact({"from": me, "gas": 20_000_000, "value": value})
    addr = w3.eth.wait_for_transaction_receipt(h)["contractAddress"]
    return w3.eth.contract(address=addr, abi=a["abi"])


ACCEPT = "60015f5260205ff3"   # returns uint256(1)
REJECT = "5f5f5260205ff3"     # returns uint256(0)
SILENT = "00"                 # returns nothing -> "no precompile here"

owner_key = keys.PrivateKey(bytes.fromhex("22" * 32))
owner = Web3.to_checksum_address(owner_key.public_key.to_address())
PQKEY = b"\xab" * 40          # stands in for the verifier's key blob
SIG = b"\x00" * 3309
DEADLINE = 2_000_000_000
KIND_EXECUTE, KIND_BATCH, KIND_CANCEL = 1, 2, 3


def make_account(verifier_rt=ACCEPT, precompile=None, key=PQKEY):
    v = raw(verifier_rt)
    pc = precompile if precompile is not None else "0x" + "00" * 20
    acct = deploy("HybridAccountV2", owner, v, pc, key,
                  Web3.keccak(b"raw-key-label"), value=0)
    w3.eth.send_transaction({"from": me, "to": acct.address,
                             "value": w3.to_wei(10, "ether")})
    return acct


def auth(acct, kind, payload_hash, channel=0, deadline=DEADLINE, key=PQKEY, sig=SIG):
    seq = acct.functions.sequences(channel).call()
    d = acct.functions.digest(kind, channel, seq, deadline, payload_hash).call()
    s = owner_key.sign_msg_hash(d)
    r_, s_, v_ = s.r, s.s, s.v
    if s_ > ORDER // 2:
        s_, v_ = ORDER - s_, 1 - v_
    return (channel, deadline, v_ + 27, r_.to_bytes(32, "big"), s_.to_bytes(32, "big"),
            key, sig)


def call_struct(target, value, data=b""):
    return (target, value, data)


def do(acct, fn, *args, gas=20_000_000):
    try:
        h = getattr(acct.functions, fn)(*args).transact({"from": me, "gas": gas})
        rc = w3.eth.wait_for_transaction_receipt(h)
        return rc["status"] == 1, rc
    except Exception:
        return False, None


# ------------------------------------------------------------------ 1. channels
print("\n1. nonce channels: a wedged channel must not block the others (v1 defect #7)")
acct = make_account()
bad = deploy("Reverter")
sink = deploy("Sink")

c0 = call_struct(bad.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", c0, auth(acct, KIND_EXECUTE, acct.functions.callHash(c0).call(), 0))
check("payment on channel 0 to a reverting recipient fails", not ok)
check("channel 0 sequence stays at 0", acct.functions.sequences(0).call() == 0)

c1 = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", c1, auth(acct, KIND_EXECUTE, acct.functions.callHash(c1).call(), 1))
check("payment on channel 1 still goes through", ok)
check("channel 1 sequence advanced", acct.functions.sequences(1).call() == 1)

# ------------------------------------------------------------------- 2. cancel
print("\n2. cancel: retire a stuck authorisation without the recipient (v1 had none)")
ok, _ = do(acct, "cancel", auth(acct, KIND_CANCEL, b"\x00" * 32, 0))
check("cancel on channel 0 succeeds", ok)
check("channel 0 sequence advanced past the stuck payment",
      acct.functions.sequences(0).call() == 1)
c2 = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", c2, auth(acct, KIND_EXECUTE, acct.functions.callHash(c2).call(), 0))
check("channel 0 usable again after cancel", ok)

# --------------------------------------------------------- 3. bounded returndata
print("\n3. bounded returndata: a hostile recipient cannot bill the relayer (v1 defect #4)")
acct = make_account()
boom = deploy("Boomer")
cb = call_struct(boom.address, 0, b"\x01")
ok, rc = do(acct, "execute", cb, auth(acct, KIND_EXECUTE, acct.functions.callHash(cb).call()))
check("call to a 100,000-byte returner succeeds", ok)
if rc:
    ev = acct.events.ReturndataTruncated().process_receipt(rc, errors=DISCARD)
    check("ReturndataTruncated emitted", len(ev) == 1,
          f"offered={ev[0]['args']['offered']} kept={ev[0]['args']['kept']}" if ev else "")
    check("kept exactly MAX_RETURNDATA", bool(ev) and ev[0]["args"]["kept"] == 1024)

# ------------------------------------------------------------- 4. reentrancy
print("\n4. reentrancy guard: no pulling later payments forward (v1 defect #3/#4)")
acct = make_account()
re_ = deploy("Reenterer")
inner_call = call_struct(sink.address, w3.to_wei(1, "ether"))
inner_auth = auth(acct, KIND_EXECUTE, acct.functions.callHash(inner_call).call(), 5)
payload = acct.encodeABI("execute", args=[inner_call, inner_auth]) \
    if hasattr(acct, "encodeABI") else \
    acct.functions.execute(inner_call, inner_auth)._encode_transaction_data()
do(re_, "arm", acct.address, bytes.fromhex(payload[2:]))
cr = call_struct(re_.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", cr, auth(acct, KIND_EXECUTE, acct.functions.callHash(cr).call()))
check("outer payment succeeds", ok)
check("recipient did attempt to reenter", re_.functions.tried().call())
check("the reentrant call was rejected", not re_.functions.succeeded().call())
check("channel 5 never advanced", acct.functions.sequences(5).call() == 0)

# ----------------------------------------------------------------- 5. batch
print("\n5. executeBatch: one authorisation, several calls, all or nothing")
acct = make_account()
s1, s2 = deploy("Sink"), deploy("Sink")
cs = [call_struct(s1.address, w3.to_wei(1, "ether")),
      call_struct(s2.address, w3.to_wei(2, "ether"))]
ok, _ = do(acct, "executeBatch", cs, auth(acct, KIND_BATCH, acct.functions.batchHash(cs).call()))
check("batch of 2 succeeds", ok)
check("both recipients paid",
      w3.eth.get_balance(s1.address) == w3.to_wei(1, "ether")
      and w3.eth.get_balance(s2.address) == w3.to_wei(2, "ether"))

acct = make_account()
csb = [call_struct(s1.address, w3.to_wei(1, "ether")),
       call_struct(bad.address, w3.to_wei(1, "ether"))]
before = w3.eth.get_balance(s1.address)
ok, _ = do(acct, "executeBatch", csb, auth(acct, KIND_BATCH, acct.functions.batchHash(csb).call()))
check("batch with one failing call reverts whole", not ok)
check("no partial payment", w3.eth.get_balance(s1.address) == before)

# --------------------------------------------------------- 6. precompile first
print("\n6. precompile first, verifier fallback (adapted from pq-agent-wallets)")
acct = make_account(verifier_rt=REJECT, precompile=raw(ACCEPT))
c = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, rc = do(acct, "execute", c, auth(acct, KIND_EXECUTE, acct.functions.callHash(c).call()))
check("precompile accepts even though the Solidity verifier would reject", ok)
if rc:
    ev = acct.events.Executed().process_receipt(rc, errors=DISCARD)
    check("event records the precompile was used",
          bool(ev) and ev[0]["args"]["precompileUsed"] is True)

acct = make_account(verifier_rt=ACCEPT, precompile=raw(REJECT))
c = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", c, auth(acct, KIND_EXECUTE, acct.functions.callHash(c).call()))
check("a precompile REJECT is final: no downgrade to the Solidity verifier", not ok)

acct = make_account(verifier_rt=ACCEPT, precompile=raw(SILENT))
c = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, rc = do(acct, "execute", c, auth(acct, KIND_EXECUTE, acct.functions.callHash(c).call()))
check("a silent (absent) precompile falls back to the verifier", ok)
if rc:
    ev = acct.events.Executed().process_receipt(rc, errors=DISCARD)
    check("event records the fallback was used",
          bool(ev) and ev[0]["args"]["precompileUsed"] is False)

# ------------------------------------------------------------ 7. key commitment
print("\n7. key commitment covers exactly what the verifier is given (v1 defect #1)")
acct = make_account()
c = call_struct(sink.address, w3.to_wei(1, "ether"))
ok, _ = do(acct, "execute", c,
           auth(acct, KIND_EXECUTE, acct.functions.callHash(c).call(), key=b"\xcd" * 40))
check("a key that is not the committed one is refused", not ok)
check("rawKeyLabel is exposed but advisory",
      acct.functions.rawKeyLabel().call() == Web3.keccak(b"raw-key-label"))

# -------------------------------------------------------- 8. cross-kind replay
print("\n8. an authorisation for one operation kind cannot be replayed as another")
acct = make_account()
c = call_struct(sink.address, w3.to_wei(1, "ether"))
a_exec = auth(acct, KIND_EXECUTE, acct.functions.callHash(c).call(), 0)
ok, _ = do(acct, "cancel", a_exec)
check("an execute authorisation is rejected by cancel", not ok)
a_cancel = auth(acct, KIND_CANCEL, b"\x00" * 32, 0)
ok, _ = do(acct, "execute", c, a_cancel)
check("a cancel authorisation is rejected by execute", not ok)

# ------------------------------------------------------------------ 9. ERC-1271
print("\n9. ERC-1271 isValidSignature (adapted from pq-agent-wallets)")
acct = make_account()
msg = Web3.keccak(b"hello")
s = owner_key.sign_msg_hash(msg)
r_, s_, v_ = s.r, s.s, s.v
if s_ > ORDER // 2:
    s_, v_ = ORDER - s_, 1 - v_
from eth_abi import encode as abi_encode
good = abi_encode(["uint8", "bytes32", "bytes32", "bytes", "bytes"],
                  [v_ + 27, r_.to_bytes(32, "big"), s_.to_bytes(32, "big"), PQKEY, SIG])
check("valid hybrid signature returns the magic value",
      acct.functions.isValidSignature(msg, good).call().hex() == "1626ba7e")
bad_sig = abi_encode(["uint8", "bytes32", "bytes32", "bytes", "bytes"],
                     [v_ + 27, r_.to_bytes(32, "big"), s_.to_bytes(32, "big"),
                      b"\xcd" * 40, SIG])
check("wrong key returns zero",
      acct.functions.isValidSignature(msg, bad_sig).call().hex() == "00000000")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + ", ".join(FAIL))
sys.exit(1 if FAIL else 0)
