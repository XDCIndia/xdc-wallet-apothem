"""Many fresh Falcon signatures: FalconVerifier (eth_call with injected code) must agree
with falcon.py's own verifier. usage: FALCON_PY=... stress_falcon.py RPC N COUNT"""
import secrets, sys, time
from sim_chain import rpc, compile_all, HERE, ck
from eth_abi import encode, decode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
import os; sys.path.append(os.environ["FALCON_PY"])
import falcon
url, n, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
logn = n.bit_length() - 1
x = compile_all(HERE, ["FalconVerifier.sol"])["FalconVerifier"]
w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})))))
C = w3.eth.contract(abi=x["abi"], bytecode=x["evm"]["bytecode"]["object"])
at = w3.eth.wait_for_transaction_receipt(C.constructor(logn).transact({"from": w3.eth.accounts[0], "gas": 16_000_000}))["contractAddress"]
code = "0x" + bytes(w3.eth.get_code(at)).hex(); c = w3.eth.contract(address=at, abi=x["abi"])
F = falcon.Falcon(n); sk, vk = F.keygen()
h = falcon.deserialize_to_poly(vk, n)
pk = bytes([logn]) + int("".join(format(v, "014b") for v in h), 2).to_bytes(n * 14 // 8, "big")
bad = 0
for i in range(count):
    m = secrets.token_bytes(32); s = F.sign(sk, m); ref = F.verify(vk, m, s)
    data = c.encode_abi("verify", args=[pk, m, bytes([0x20 | logn]) + s[1:]])
    for gas in (30_000_000,):
        try: got = int(rpc(url, "eth_call", {"to": at, "data": data, "gas": hex(gas)}, "latest", {at: {"code": code}}), 16) == 1
        except Exception as e: got = str(e)[:80]
    if got is not ref or not ref:
        bad += 1; print(i, "reference", ref, "contract", got, "used bytes", len(s[41:].rstrip(b"\0")), "of", len(s) - 41, flush=True)
print(f"Falcon-{n}: {count} signatures, {bad} not accepted by both")
