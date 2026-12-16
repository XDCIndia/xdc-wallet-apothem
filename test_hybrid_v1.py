"""HybridAccount (v1): the three defects reported against it, issues #2, #3 and #7.

Uses the bytecode in xdc-post-quantum-wallet/artifacts.json, the one that gets deployed.
A stub verifier is enough here: these tests are about what happens AFTER the signatures.
Real ML-DSA-65 runs through `apothem_run.py all --local`.
"""
import hashlib, json, os, sys
import solcx
from eth_abi import encode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from live_common import ecdsa_sign, new_owner

HERE = os.path.dirname(os.path.abspath(__file__))
V1 = json.load(open(os.path.join(HERE, "xdc-post-quantum-wallet", "artifacts.json")))["HybridAccount"]
solcx.set_solc_version("0.8.30")
HELP = solcx.compile_source("""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Yes { function verify(bytes calldata, bytes32, bytes calldata s) external pure returns (bool) { return s[0] == 0x01; } }
contract Good { receive() external payable {} }
contract Bad { receive() external payable { revert("no"); } }
contract Big { fallback() external payable { assembly { return(0, 200000) } } }
contract Again {
    bytes next; bool public entered;
    function arm(bytes calldata n) external { next = n; }
    receive() external payable { if (next.length != 0) { bytes memory n = next; delete next; (entered,) = msg.sender.call(n); } }
}""", output_values=["abi", "bin"], evm_version="cancun")
w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(
    genesis_parameters=PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})))))
me = w3.eth.accounts[0]
PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{'  ' + str(detail) if detail else ''}")


def deploy(abi, code, *args):
    h = w3.eth.contract(abi=abi, bytecode=code).constructor(*args).transact({"from": me, "gas": 10_000_000})
    return w3.eth.contract(address=w3.eth.wait_for_transaction_receipt(h).contractAddress, abi=abi)


def helper(n):
    v = HELP["<stdin>:" + n]
    return deploy(v["abi"], v["bin"])


key, owner = new_owner()
SIG = b"\1" + b"\0" * 3308
yes, good, bad, big, again = map(helper, ("Yes", "Good", "Bad", "Big", "Again"))


def wallet():
    w = deploy(V1["abi"], V1["bytecode"], owner, yes.address, b"\7" * 1952)
    w3.eth.send_transaction({"from": me, "to": w.address, "value": 10**19})
    return w


def pay(w, to, n, sig=SIG, k=key):
    p = (to.address, 10**17, 2**40, b"")
    return w.functions.execute(p, *ecdsa_sign(k, w.functions.digest(p, n).call()), sig)


def cancel(w, n, sig=SIG, k=key):
    return w.functions.cancel(2**40, *ecdsa_sign(k, w.functions.cancelDigest(n, 2**40).call()), sig)


def send(f, gas=6_000_000):
    return w3.eth.wait_for_transaction_receipt(f.transact({"from": me, "gas": gas}))


w = wallet()
print("payment digest is unchanged, so wallet.py and old signatures still fit")
p = (good.address, 10**17, 2**40, b"abc")
sha = lambda b: hashlib.sha256(b).digest()
check("digest", w.functions.digest(p, 5).call() == sha(encode(
    ["bytes32", "uint256", "address", "uint256", "address", "uint256", "uint256", "bytes32"],
    [sha(b"XDC-HybridAccount-Payment-v1"), w3.eth.chain_id, w.address, 5, good.address, 10**17, 2**40, sha(b"abc")])))

print("#2 a huge answer from the recipient")
r = send(pay(w, big, 0))
check("payment succeeds", r.status == 1)
check("at most 1,024 bytes come back", len(pay(w, big, 1).call({"gas": 6_000_000})) == 1024)
small = send(pay(w, good, 1)).gasUsed
words = 200_000 // 32
own = 3 * words + words * words // 512  # what the recipient spends to make its answer
extra = r.gasUsed - small - own
check("the wallet adds nothing for copying it", extra < 20_000, f"{extra} gas on top of the recipient's own {own}")

print("#3 a recipient that calls back")
queued = bytes.fromhex(w.encode_abi("execute", pay(w, good, 3).args)[2:])
send(again.functions.arm(queued))
b = w3.eth.get_balance(good.address)
check("outer payment succeeds", send(pay(w, again, 2)).status == 1)
check("the next signed payment was not pulled forward", not again.functions.entered().call() and w.functions.nonce().call() == 3 and w3.eth.get_balance(good.address) == b)
check("it still works on its own", send(pay(w, good, 3)).status == 1)
send(again.functions.arm(bytes.fromhex(w.encode_abi("cancel", cancel(w, 5).args)[2:])))
send(pay(w, again, 4))
check("cancel cannot be called from inside a payment", not again.functions.entered().call() and w.functions.nonce().call() == 5)

print("#7 a recipient that always reverts")
w = wallet()
p1 = pay(w, good, 1)  # signed in advance
check("the payment fails and blocks the queue", send(pay(w, bad, 0)).status == 0 and send(p1).status == 0 and w.functions.nonce().call() == 0)
other, _ = new_owner()
check("cancel needs the ECDSA signature", send(cancel(w, 0, k=other)).status == 0)
check("cancel needs the ML-DSA signature", send(cancel(w, 0, sig=b"\2" + SIG[1:])).status == 0)
pp = (good.address, 10**17, 2**40, b"")
check("a payment signature cannot cancel", send(w.functions.cancel(2**40, *ecdsa_sign(key, w.functions.digest(pp, 0).call()), SIG)).status == 0)
c0 = cancel(w, 0)
check("cancel skips it", send(c0).status == 1 and w.functions.nonce().call() == 1)
check("cancel cannot be replayed", send(c0).status == 0)
check("the payment signed in advance now works", send(p1).status == 1 and w.functions.nonce().call() == 2)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
