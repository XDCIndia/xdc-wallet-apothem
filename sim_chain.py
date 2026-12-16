"""Dry-run HybridAccountV3 on a live chain without funds or keys on it.

usage: sim_chain.py RPC [RPC ...]
Everything happens in one eth_call per signer set (SimWallet.sol): deploy, pay,
tampered payment per signer, replay. Uses the node's real precompiles and fork
rules. Where the chain has no ML-DSA-65 precompile, the pure-Solidity verifier is
injected with eth_call state overrides, so there its deployment itself is NOT tested.
"""
import hashlib, json, os, secrets, sys, time, urllib.request
import rlp
from eth_abi import encode, decode
from eth_utils import keccak, to_checksum_address as ck
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
from hybrid_v3 import *
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "xdc-post-quantum-wallet"))
ART = compile_all(HERE, ["HybridAccountV3.sol", "PQVerifiers.sol", "SimWallet.sol"])
sha = lambda b: hashlib.sha256(b).digest()
ZERO = "0x" + "00" * 20
mk = lambda a, n: ck(keccak(rlp.encode([bytes.fromhex(a[2:]), n]))[12:])
OUT = "(address,bool,bytes,bool,uint256,bool[],bool,bytes,uint256)"
CALL_GAS = int(os.environ.get("CALL_GAS", 50_000_000))


def rpc(url, m, *a):
    err = None
    for _ in range(3):
        try:
            q = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=list(a))).encode(),
                                       {"Content-Type": "application/json", "User-Agent": "curl/8"})
            j = json.load(urllib.request.urlopen(q, timeout=60))
            if "error" in j:
                raise RuntimeError(str(j["error"])[:300])
            return j["result"]
        except OSError as e:
            err = e; time.sleep(2)
    raise err


def solidity_verifier(k65):
    """Deploy the ZKNox verifier + adapter in a local EVM; return (adapter, code overrides)."""
    from expand65 import blob
    base = os.path.join(HERE, "xdc-post-quantum-wallet")
    art = json.load(open(os.path.join(base, "artifacts.json")))
    rt = bytes.fromhex(open(os.path.join(base, "f1600_helper_runtime.hex")).read().strip().removeprefix("0x"))
    g = PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})
    w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(genesis_parameters=g))))
    tx = {"from": w3.eth.accounts[0], "gas": 16_000_000}

    def create(data):
        r = w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction({**tx, "data": data}))
        assert r["status"] == 1
        return r["contractAddress"]

    def deploy(name, *args):
        x = art[name]
        at = create(w3.eth.contract(abi=x["abi"], bytecode=x["bytecode"]).constructor(*args).data_in_transaction)
        return w3.eth.contract(address=at, abi=x["abi"])

    helper = create("0x61%04x80600a3d393df3" % len(rt) + rt.hex())
    zk = deploy("ZKNOX_dilithium65", helper)
    key = blob(k65.pk)
    ptr = zk.functions.setKey(key).call(tx)  # two packed 20-byte addresses
    p0, p1 = ptr[:20], ptr[20:40]
    w3.eth.wait_for_transaction_receipt(zk.functions.setKey(key).transact(tx))
    adapter = deploy("MLDSA65Adapter", zk.address, k65.pk, ck(p0), ck(p1))
    code = {x: "0x" + bytes(w3.eth.get_code(x)).hex() for x in map(ck, (helper, zk.address, p0, p1, adapter.address))}
    return adapter.address, code


def run(url, names, verifiers=None, overrides=None, keys=None):
    chain = int(rpc(url, "eth_chainId"), 16)
    frm = ck(secrets.token_bytes(20)); driver = mk(frm, 0)
    pq = keys or [PQKey(n) for n in names]
    existing, n, addrs = verifiers or [ZERO] * len(pq), 1, []
    for e in existing:
        if e == ZERO:
            addrs.append(mk(driver, n)); n += 1
        else:
            addrs.append(e)
    wallet = mk(driver, n)
    ks = Keyset(pq, addrs)
    S = "(address,bytes32)[]"
    setup = sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"], [sha(b"XDC-HybridAccount-v3-setup"), chain,
                sha(encode(["address", S], [ks.owner, ks.signers])), 0, NO_ENTRYPOINT]))
    cfg = sha(encode(["uint64", "address", S], [0, ks.owner, ks.signers]))
    to, dl = ck(secrets.token_bytes(20)), 2**40
    c = (to, 10**17, b"")
    h = sha(encode(["bytes32", "uint256", "address", "bytes32", "uint8", "uint192", "uint64", "uint256", "bytes32"],
            [sha(b"XDC-HybridAccount-v3"), chain, wallet, cfg, EXECUTE, 0, 0, dl,
             sha(encode(["address", "uint256", "bytes32"], [to, 10**17, sha(b"")]))]))
    a = ART["SimWallet"]
    sc = [(e, ck("0x%040x" % SCHEMES[k.scheme][0]), SCHEMES[k.scheme][1], SCHEMES[k.scheme][2], PK_SIG_MSG)
          for e, k in zip(existing, pq)]
    setup_sigs, pay_sigs = ks.sigs(setup), ks.sigs(h)
    ov = {frm: {"balance": hex(10**24)}, **{x: {"code": y} for x, y in (overrides or {}).items()}}

    def call(tamper, pay):
        data = Web3().eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"]).constructor(
            sc, ks.owner, [k.key_hash for k in pq], setup_sigs, c, (0, dl, pay_sigs), tamper, pay).data_in_transaction
        raw = rpc(url, "eth_call", {"from": frm, "data": data, "value": hex(10**18), "gas": hex(CALL_GAS)}, "latest", ov)
        return decode([OUT], bytes.fromhex(raw[2:]))[0]

    t, o = call(True, False), call(False, True)
    ok = t[1] and o[1] and o[3] and all(t[5]) and o[6] and ck(o[0]) == ck(t[0]) == wallet
    print(f"  [{'PASS' if ok else 'FAIL'}] ECDSA + {' + '.join(names)}: deployed={o[1]} paid={o[3]} "
          f"tampered refused={list(t[5])} replay refused={o[6]} execution gas={o[4]}"
          + (f" pay error=0x{o[7].hex()[:72]} with {o[8]} gas left" if o[1] and not o[3] else "")
          + (f" deploy error=0x{o[2].hex()[:72]}" if not o[1] else ""))
    return ok, None


def present(url, scheme):
    a = "0x%040x" % SCHEMES[scheme][0]
    return len(rpc(url, "eth_call", {"to": a, "data": "0x00"}, "latest")) == 66


if __name__ == "__main__":
    good = True
    for url in sys.argv[1:]:
        print(f"\n== {url} chain {int(rpc(url, 'eth_chainId'), 16)} head {int(rpc(url, 'eth_blockNumber'), 16)} "
              f"{rpc(url, 'web3_clientVersion')}")
        have = {s for s in SCHEMES if present(url, s)}
        print("  precompiles:", ", ".join(sorted(have)) or "none")
        for names in (["ML-DSA-65"], ["SLH-DSA-SHA2-128s"], ["ML-DSA-65", "SLH-DSA-SHA2-128s"]):
            if set(names) <= have:
                good &= run(url, names)[0]
        if "ML-DSA-65" not in have:
            print("  control (FAIL expected): a precompile-only wallet must be refused at deployment")
            ok, _ = run(url, ["ML-DSA-65"])
            good &= not ok
        k = PQKey("ML-DSA-65")
        adapter, code = solidity_verifier(k)
        print("  Solidity verifier (injected):")
        good &= run(url, ["ML-DSA-65"], [adapter], code, [k])[0]
    sys.exit(0 if good else 1)
