"""Addresses known before deployment, and their return from the 24 backup words.

    python test_address.py            run the checks
    python test_address.py --vectors  also rewrite fixtures/address-vectors.json, which
                                      app/scripts/check-address.ts checks the app against
"""
import json, os, sys
import pq_precompiles
pq_precompiles.install()
from eth_abi import encode
from web3 import Web3
from hybrid_v3 import *
import wallet_backup as wb
import wallet_address as wa
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "test_hybrid_v3.py"), encoding="utf-8").read()
exec(SRC[:SRC.index('print("\\n1. every scheme')])  # the V3 harness: deploy, account, pay, check
ART.update(compile_all(HERE, ["HybridDeployer.sol"]))
REG_TEST = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
// The registry layout of xOneRS pq_tx.rs as Solidity declares it: slot 0, slot 1, slot 2.
contract RegistryLayout {
    mapping(address => uint256) entry;
    mapping(address => bytes32[1000]) key;
    mapping(bytes32 => address) owner;
    function register(address a, uint16 alg, bytes calldata k) external {
        entry[a] = (uint256(alg) << 8) | 1;
        owner[keccak256(k)] = a;
        for (uint256 i; i * 32 < k.length; ++i) {
            bytes32 w;
            uint256 end = i * 32 + 32 > k.length ? k.length : i * 32 + 32;
            bytes memory part = k[i * 32:end];
            assembly { w := mload(add(part, 32)) }
            key[a][i] = w;
        }
    }
}'''
import solcx
ART.update(solcx.compile_standard({"language": "Solidity", "sources": {"R.sol": {"content": REG_TEST}},
    "settings": {"evmVersion": "cancun", "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}})["contracts"]["R.sol"])

dep = deploy("HybridDeployer")
BYTECODE = bytes.fromhex(ART["HybridAccountV3"]["evm"]["bytecode"]["object"])
CHAIN = w3.eth.chain_id
SCH = ["ML-DSA-65", "SLH-DSA-SHA2-128s"]
VER = [V65, VSLH]


def proof_for(ks, delay=DELAY):
    return encode([wa.SIGS], [ks.sigs(setup_digest(ks, delay))])


print("\n1. the address is known before the wallet exists")
secret = wb.new_secret()
words = wb.to_words(secret)
ks = wb.keyset(secret, SCH, VER)
where = wa.wallet_address(BYTECODE, dep.address, CHAIN, ks.owner, ks.signers, DELAY, NO_ENTRYPOINT)
s0 = wa.salt(CHAIN, ks.owner, ks.signers)
init = wa.init_code(BYTECODE, ks.owner, ks.signers, DELAY, NO_ENTRYPOINT)
check("offline address == HybridDeployer.addressOf on chain", dep.functions.addressOf(s0, Web3.keccak(init)).call() == where, where)
check("xdc form", wa.xdc_form(where) == "xdc" + where[2:] and len(wa.xdc_form(where)) == 43, wa.xdc_form(where))
check("nothing there yet", w3.eth.get_code(where) == b"")
w3.eth.send_transaction({"from": me, "to": where, "value": 3 * 10**18})
check("it can receive money before it exists", w3.eth.get_balance(where) == 3 * 10**18)

print("\n2. the same words and index give the same address, on another machine")
ks2 = wb.keyset(wb.from_words(" ".join(words.upper().split())), SCH, VER)
check("same keys from the words", ks2.owner == ks.owner and ks2.signers == ks.signers)
check("same address from the words", wa.wallet_address(BYTECODE, dep.address, CHAIN, ks2.owner, ks2.signers, DELAY, NO_ENTRYPOINT) == where)
check("generation 1 keys differ from generation 0", wb.keyset(secret, SCH, VER, generation=1).owner != ks.owner)
ks_i1 = wb.keyset(secret, SCH, VER, index=1)
a1 = wa.wallet_address(BYTECODE, dep.address, CHAIN, ks_i1.owner, ks_i1.signers, DELAY, NO_ENTRYPOINT)
check("index 1 is another wallet", a1 != where)
check("another chain id is another address", wa.wallet_address(BYTECODE, dep.address, CHAIN + 1, ks.owner, ks.signers, DELAY, NO_ENTRYPOINT) != where)
check("another delay is another address", wa.wallet_address(BYTECODE, dep.address, CHAIN, ks.owner, ks.signers, DELAY + 1, NO_ENTRYPOINT) != where)
p1, p2 = proof_for(ks), proof_for(ks)
check("two proofs differ (randomised signing) yet the address does not", p1 != p2)

print("\n3. deployment on first use, at exactly that address")
C = lambda: dep.functions.deployWithProof(s0, init, p1)
bad = Keyset(ks.pq, ks.verifiers)  # same PQ keys, another ECDSA key
refused_any = lambda fn: why(fn) is not None
check("a proof from other keys is refused", "ClassicalAuthFailed" == why(dep.functions.deployWithProof(s0, init, proof_for(bad))))
check("no proof is refused", refused_any(dep.functions.deployWithProof(s0, init, b"")))
class Raw:
    def __init__(self, data): self.data = data
    def call(self, tx): return w3.eth.call(dict(tx, data=self.data))
check("deploying the empty-proof code directly from an account is refused", refused_any(Raw(init)))
check("deploy() with the empty-proof code is refused (no proof to hand over)", refused_any(dep.functions.deploy(s0, init)))
check("the address it will use", C().call({"from": me, "gas": 25_000_000}) == where)
rc = send(C())
acct = w3.eth.contract(address=where, abi=ART["HybridAccountV3"]["abi"])
check("deployed there", rc["status"] == 1 and w3.eth.get_code(where) != b"", f"{rc['gasUsed']} gas")
check("the money sent earlier is in the wallet", w3.eth.get_balance(where) == 3 * 10**18)
check("its keys are the backup's", acct.functions.owner().call() == ks.owner and [tuple(x) for x in acct.functions.signers().call()] == ks.signers)
check("the restored keys pay from it", send(pay(acct, ks2))["status"] == 1)
check("deploying again returns the same wallet", dep.functions.deployWithProof(s0, init, p2).call() == where)
check("the proof is not left behind", dep.functions.setupProof().call() == b"")

print("\n4. xOne PQ registry (info only: xOne derives no address from a PQ key)")
reg = deploy("RegistryLayout")
k = ks.pq[0]
send(reg.functions.register(ks.owner, 2, k.pk))
want = wa.xone_registry(ks.owner, 2, k.pk)
got = {s: w3.eth.get_storage_at(reg.address, int.from_bytes(s, "big")) for s in want}
check(f"entry, owner and {len(k.pk) // 32 + 1} key slots match Solidity's mapping layout", all(got[s] == v for s, v in want.items()), len(want))
entry = [v for s, v in want.items() if v[-2:] == b"\x02\x01"]
check("entry word is (pq_alg << 8) | MODE_HYBRID = 0x0201 for ML-DSA-65, as xone-executor hybrid.rs tests use", len(entry) == 1)

if "--vectors" in sys.argv or not os.path.exists(os.path.join(HERE, "fixtures", "address-vectors.json")):
    # Fixed inputs, so the TypeScript side can be checked without a chain. The bytecode is a
    # stand-in: the app compiles its own, and the vector tests the arithmetic.
    fixed = bytes(range(32))
    v_ = ["0x" + "11" * 20, "0x" + "22" * 20]
    vectors = []
    for idx, gen, sch in ((0, 0, ["ML-DSA-65"]), (1, 0, ["ML-DSA-65", "SLH-DSA-SHA2-128s"]), (2, 0, ["ML-DSA-44", "ML-DSA-87"]),
                          (0, 3, ["ML-DSA-65", "SLH-DSA-SHA2-192s"])):
        kk = wb.keyset(fixed, sch, [Web3.to_checksum_address(x) for x in v_[:len(sch)]], index=idx, generation=gen)
        code = b"\x60\x00\x60\x00\xf3"
        vectors.append({
            "secret": fixed.hex(), "words": wb.to_words(fixed), "index": idx, "generation": gen, "chainId": 5051, "schemes": sch,
            "seeds": [wb.seed(fixed, s, idx, gen).hex() for s in sch], "owner": kk.owner, "ecdsaKey": "0x" + kk.ec.to_bytes().hex(),
            "keyHashes": ["0x" + k.key_hash.hex() for k in kk.pq], "signers": [[a, "0x" + h.hex()] for a, h in kk.signers],
            "delay": 3600, "entryPoint": NO_ENTRYPOINT, "deployer": "0x" + "33" * 20, "bytecode": "0x" + code.hex(),
            "salt": "0x" + wa.salt(5051, kk.owner, kk.signers, idx).hex(),
            "initCodeHash": "0x" + Web3.keccak(wa.init_code(code, kk.owner, kk.signers, 3600, NO_ENTRYPOINT)).hex(),
            "address": wa.wallet_address(code, "0x" + "33" * 20, 5051, kk.owner, kk.signers, 3600, NO_ENTRYPOINT, idx),
        })
    with open(os.path.join(HERE, "fixtures", "address-vectors.json"), "w", newline="\n") as f:
        json.dump(vectors, f, indent=1)
    print("  wrote fixtures/address-vectors.json")
vec = json.load(open(os.path.join(HERE, "fixtures", "address-vectors.json")))
for v in vec:
    kk = wb.keyset(wb.from_words(v["words"]), v["schemes"], [s[0] for s in v["signers"]], index=v["index"], generation=v["generation"])
    check(f"vector index {v['index']} generation {v['generation']}: keys and address reproduce", kk.owner == v["owner"]
          and wa.wallet_address(bytes.fromhex(v["bytecode"][2:]), v["deployer"], v["chainId"], kk.owner, kk.signers,
                                v["delay"], v["entryPoint"], v["index"]) == v["address"])

print("\n5. digest vectors for the app (app/scripts/check-address.ts checks app/src/wallet.ts against them)")
fixed = bytes(range(32))
fk = wb.keyset(fixed, SCH, VER)
facct = account(fk, fund=False)
nk = wb.keyset(fixed, SCH, VER, generation=1)
cfg_next = facct.functions.configHash(nk.owner, nk.signers).call()
dv = {
    "chainId": CHAIN, "account": facct.address, "words": wb.to_words(fixed), "schemes": SCH, "verifiers": VER, "delay": DELAY,
    "owner": fk.owner, "nextOwner": nk.owner,
    "configId": "0x" + facct.functions.configId().call().hex(),
    "setupDigest": "0x" + setup_digest(fk, DELAY).hex(),
    "configHashNext": "0x" + cfg_next.hex(),
    "rotateDigest": "0x" + facct.functions.digest(ROTATE, 1, 0, 2**40, cfg_next).call().hex(),
    "rotationProofDigest": "0x" + facct.functions.rotationProofDigest(nk.owner, nk.signers).call().hex(),
    "recoveryProofDigest": "0x" + facct.functions.recoveryProofDigest(cfg_next, 7 * 86400).call().hex(),
    "recoveryPayload": "0x" + Web3.solidity_keccak(["bytes"], [b""]).hex(),  # replaced below
}
import hashlib
dv["recoveryPayload"] = "0x" + hashlib.sha256(encode(["bytes32", "uint256"], [cfg_next, 7 * 86400])).hexdigest()
want_vec = os.path.join(HERE, "fixtures", "wallet-digest-vectors.json")
if "--vectors" in sys.argv or not os.path.exists(want_vec):
    with open(want_vec, "w", newline="\n") as f:
        json.dump(dv, f, indent=1)
    print("  wrote fixtures/wallet-digest-vectors.json")
old = json.load(open(want_vec))
same = {k: v for k, v in dv.items() if k not in ("account", "configId", "rotationProofDigest", "recoveryProofDigest", "rotateDigest")}
check("stored digest vectors still match the contract", all(old[k] == v for k, v in same.items()) and old["chainId"] == CHAIN)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
