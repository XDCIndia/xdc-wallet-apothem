"""sim_chain.py for the schemes with no precompile: Falcon-512, Falcon-1024, leanXMSS.

usage: FALCON_PY=... sim_extra.py RPC [RPC ...]
The verifier's code is injected with a state override; its own deployment is checked
separately with eth_estimateGas.
"""
import sys
from extra_signers import ExtraKey
from sim_chain import *

V = compile_all(HERE, ["FalconVerifier.sol", "LeanXmssVerifier.sol"])
g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
lw3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=g))))


def local(name, *a):
    """deploy locally; return (address, runtime with immutables, init code)"""
    x = V[name]
    init = lw3.eth.contract(abi=x["abi"], bytecode=x["evm"]["bytecode"]["object"]).constructor(*a).data_in_transaction
    h = lw3.eth.send_transaction({"from": lw3.eth.accounts[0], "data": init, "gas": 16_000_000})
    at = lw3.eth.wait_for_transaction_receipt(h)["contractAddress"]
    return at, "0x" + bytes(lw3.eth.get_code(at)).hex(), init


VER = {"Falcon-512": local("FalconVerifier", 9), "Falcon-1024": local("FalconVerifier", 10),
       "leanXMSS": local("LeanXmssVerifier")}
falcon_keys = {s: ExtraKey(s) for s in ("Falcon-512", "Falcon-1024")}
if __name__ == "__main__":
    good = True
    for url in sys.argv[1:]:
        b = rpc(url, "eth_getBlockByNumber", "latest", False)
        print(f"\n== {url} chain {int(rpc(url, 'eth_chainId'), 16)} head {int(b['number'], 16)} block gas {int(b['gasLimit'], 16)}")
        for s, (at, code, init) in VER.items():
            k = falcon_keys.get(s) or ExtraKey(s)
            try:
                good &= run(url, [s], [at], {at: code}, [k])[0]
                frm = ck(secrets.token_bytes(20))
                e = int(rpc(url, "eth_estimateGas", {"from": frm, "data": init}, "latest", {frm: {"balance": hex(10**24)}}), 16)
                print(f"         deploying this verifier: {e} gas, fits in a block: {e < int(b['gasLimit'], 16)}")
            except Exception as e:
                good = False
                print(f"  [FAIL] {s}: {str(e)[:300]}")
    sys.exit(0 if good else 1)
