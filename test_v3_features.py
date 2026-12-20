"""ERC-4337, address before deployment, token receiving and backup for HybridAccountV3.

Runs against the official ERC-4337 v0.7.0 EntryPoint and OpenZeppelin tokens, with real
signatures. They are not copied into this repo, so fetch them once:

  git clone --depth 1 -b v0.7.0 https://github.com/eth-infinitism/account-abstraction aa
  git clone --depth 1 -b v5.0.2 https://github.com/OpenZeppelin/openzeppelin-contracts oz
  AA_DIR=aa OZ_DIR=oz python test_v3_features.py
"""
import hashlib, os, stat, sys, tempfile, warnings
warnings.filterwarnings("ignore", message="The log with transaction hash")
import pq_precompiles
pq_precompiles.install()
import solcx
from eth_abi import encode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import Web3, EthereumTesterProvider
import wallet_backup as wb
from hybrid_v3 import *
from live_common import compile_all

HERE = os.path.dirname(os.path.abspath(__file__))
if not (os.environ.get("AA_DIR") and os.environ.get("OZ_DIR")):
    sys.exit(__doc__)
AA, OZ = (os.path.abspath(os.environ[k]) for k in ("AA_DIR", "OZ_DIR"))
ART = compile_all(HERE, ["HybridAccountV3.sol", "PQVerifiers.sol", "HybridDeployer.sol", "HybridAccountV2Helpers.sol"])
TOKENS = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
contract N is ERC721("n","n") { function mint(address a, uint256 i) external { _safeMint(a, i); } }
contract M is ERC1155("") {
    function mint(address a) external { _mint(a, 1, 5, ""); }
    function many(address a) external { uint256[] memory i = new uint256[](2); i[0] = 1; i[1] = 2; _mintBatch(a, i, i, ""); }
}'''
out = solcx.compile_standard({
    "language": "Solidity",
    "sources": {"aa/core/EntryPoint.sol": {"urls": [f"{AA}/contracts/core/EntryPoint.sol"]}, "T.sol": {"content": TOKENS}},
    "settings": {"remappings": [f"aa/={AA}/contracts/", f"@openzeppelin/contracts/={OZ}/contracts/"],
                 "optimizer": {"enabled": True, "runs": 200}, "viaIR": True, "evmVersion": "cancun",
                 "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}}, allow_paths=f"{AA},{OZ}")
for f in out["contracts"].values():
    for n, v in f.items():
        if n in ("EntryPoint", "N", "M"):
            ART[n] = v

w3 = Web3(EthereumTesterProvider(EthereumTester(PyEVMBackend(
    genesis_parameters=PyEVMBackend._generate_genesis_params(overrides={"gas_limit": 60_000_000})))))
me, stranger = w3.eth.accounts[:2]
PASS, FAIL = [], []
OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
SIGS = "(uint8,bytes32,bytes32,(bytes,bytes)[])"
sha = lambda b: hashlib.sha256(b).digest()


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{'  ' + str(detail) if detail else ''}")


def creation(name, *args):
    a = ART[name]
    return w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"]).constructor(*args).data_in_transaction


def at(name, address):
    return w3.eth.contract(address=address, abi=ART[name]["abi"])


def run(tx, frm=None):
    return w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction({"from": frm or me, "gas": 25_000_000, **tx}))


def deploy(name, *args):
    r = run({"data": creation(name, *args)})
    assert r.status == 1, name
    return at(name, r.contractAddress)


def error(call):
    """'' if the call works, else its error text with any custom error named."""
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


ep, dep = deploy("EntryPoint"), deploy("HybridDeployer")
sink, bad = deploy("Sink"), deploy("Reverter")
run({"to": ep.address, "value": 10**19})  # eth_call "from" the EntryPoint needs a balance for gas
VER = {s: deploy("PrecompileVerifier", s, Web3.to_checksum_address("0x%040x" % a), n, m, PK_SIG_MSG, 0).address
       for s, (a, n, m) in SCHEMES.items()}


def setup(ks, entry):
    cfg = sha(encode(["address", "(address,bytes32)[]"], [ks.owner, ks.signers]))
    return ks.sigs(sha(encode(["bytes32", "uint256", "bytes32", "uint256", "address"],
                              [sha(b"XDC-HybridAccount-v3-setup"), w3.eth.chain_id, cfg, 3600, entry])))


def wallet(ks, entry=None, fund=10**19):
    entry = entry or ep.address
    a = deploy("HybridAccountV3", ks.owner, ks.signers, 3600, entry, setup(ks, entry))
    if fund:
        run({"to": a.address, "value": fund})
    return a


def userop(a, ks, calls, init=b"", nonce=None, digest=None, sig=None):
    """A signed operation. The wallet need not exist yet if `digest` is given."""
    data = at("HybridAccountV3", a).encode_abi("executeUserOp", [calls])
    n = ep.functions.getNonce(a, 0).call() if nonce is None else nonce
    gas = lambda x, y: x.to_bytes(16, "big") + y.to_bytes(16, "big")
    op = [a, n, init, bytes.fromhex(data[2:]), gas(15_000_000 if init else 3_000_000, 1_000_000), 100_000, gas(10**9, 10**10), b"", b""]
    h = ep.functions.getUserOpHash(tuple(op)).call()
    if sig is None:
        d = digest(h) if digest else at("HybridAccountV3", a).functions.userOpDigest(h).call()
        sig = encode([SIGS], [ks.sigs(d)])
    op[8] = sig
    return op


handle = lambda *ops: ep.functions.handleOps([tuple(o) for o in ops], stranger)
simulate = lambda *ops: error(lambda: handle(*ops).call({"from": me, "gas": 40_000_000}))
submit = lambda *ops: run(handle(*ops).build_transaction({"from": me, "gas": 40_000_000}))
bal = w3.eth.get_balance

secret = wb.new_secret()
ks = wb.keyset(secret, ["ML-DSA-65"], [VER["ML-DSA-65"]])
a = wallet(ks)
pay = [(sink.address, 10**17, b"")]

print("\n1. ERC-4337 through the official EntryPoint")
size = len(ART["HybridAccountV3"]["evm"]["deployedBytecode"]["object"]) // 2
check("runtime fits the 24,576-byte limit", size <= 24576, f"{size} bytes")
b, s = bal(a.address), bal(sink.address)
op = userop(a.address, ks, pay)
r = submit(op)
ev = ep.events.UserOperationEvent().process_receipt(r)
check("operation pays the recipient", r.status == 1 and bal(sink.address) - s == 10**17 and ev[0].args.success, f"gas {r.gasUsed}")
check("the wallet pays its own gas, the bundler is repaid", b - bal(a.address) > 10**17 and bal(stranger) > 10**24)
check("replay refused", "AA25" in simulate(op))
op = userop(a.address, ks, pay); t = list(op); t[3] = userop(a.address, ks, [(stranger, 10**18, b"")])[3]
check("control: untouched operation is valid", simulate(op) == "")
check("changed recipient refused", "AA24" in simulate(t))
two = wb.keyset(secret, ["ML-DSA-65"], [VER["ML-DSA-65"]], index=1)
g = ks.sigs(a.functions.userOpDigest(ep.functions.getUserOpHash(tuple(op)).call()).call())
w = two.sigs(a.functions.userOpDigest(ep.functions.getUserOpHash(tuple(op)).call()).call())
mix = lambda e, q: [*op[:8], encode([SIGS], [(*e[:3], q)])]
check("wrong ECDSA key refused", "AA24" in simulate(mix(w, g[3])))
check("wrong ML-DSA key refused", "AA24" in simulate(mix(g, w[3])))
check("ECDSA alone refused", "AA24" in simulate(mix(g, [])))
check("placeholder signature gives 1, no revert", a.functions.validateUserOp(tuple([*op[:8], b"\1" * 65]), b"\0" * 32, 0).call({"from": ep.address}) == 1)
check("stranger cannot call validateUserOp", "NotEntryPoint" in error(lambda: a.functions.validateUserOp(tuple(op), b"\0" * 32, 10**18).call({"from": stranger})))
check("stranger cannot call executeUserOp", "NotEntryPoint" in error(lambda: a.functions.executeUserOp(pay).call({"from": stranger})))
hh = ep.functions.getUserOpHash(tuple(op)).call()
check("signature over the bare operation hash refused", "AA24" in simulate([*op[:8], encode([SIGS], [ks.sigs(hh)])]))
check("ERC-1271 signature cannot be used as an operation", "AA24" in simulate([*op[:8], encode([SIGS], [ks.sigs(a.functions.messageDigest(hh).call())])]))
c = pay[0]
n0, b0 = ep.functions.getNonce(a.address, 0).call(), bal(sink.address)
r = submit(userop(a.address, ks, [c, (bad.address, 1, b"")]))
check("one failing call undoes the whole batch", r.status == 1 and bal(sink.address) == b0 and not ep.events.UserOperationEvent().process_receipt(r)[0].args.success)
check("and does not block the next operation", ep.functions.getNonce(a.address, 0).call() == n0 + 1 and submit(userop(a.address, ks, pay)).status == 1 and bal(sink.address) - b0 == 10**17)
r = run(a.functions.execute(c, auth(a, ks, EXECUTE, a.functions.callHash(c).call())).build_transaction({"from": me, "gas": 10**7}))
check("direct payments still work beside it", r.status == 1)
broke = wallet(two, fund=0)
run(ep.functions.depositTo(broke.address).build_transaction({"from": stranger, "value": 10**18, "gas": 10**6}), stranger)
check("someone else can pay the gas", submit(userop(broke.address, two, [(sink.address, 0, b"")])).status == 1 and bal(broke.address) == 0)

print("\n2. the EntryPoint is fixed by the owner's signatures")
evil = deploy("EntryPoint")
mk = lambda entry, proof: error(lambda: w3.eth.call({"from": me, "gas": 25_000_000, "data": creation("HybridAccountV3", ks.owner, ks.signers, 3600, entry, proof)}))
check("control: approved EntryPoint deploys", mk(ep.address, setup(ks, ep.address)) == "")
check("a deployer cannot swap in another EntryPoint", "ClassicalAuthFailed" in mk(evil.address, setup(ks, ep.address)))
check("or add one the owner left out", "ClassicalAuthFailed" in mk(ep.address, setup(ks, NO_ENTRYPOINT)))
check("an address without code is refused", "BadEntryPoint" in mk(stranger, setup(ks, stranger)))
off = wallet(ks, NO_ENTRYPOINT)
check("without one, nobody can use the ERC-4337 functions", all("NotEntryPoint" in error(lambda f=f: off.functions.executeUserOp(pay).call({"from": f})) for f in (me, ep.address)))

print("\n3. address known before deployment")
new = wb.keyset(secret, ["ML-DSA-65", "SLH-DSA-SHA2-128s"], [VER["ML-DSA-65"], VER["SLH-DSA-SHA2-128s"]], index=7)
init = bytes.fromhex(creation("HybridAccountV3", new.owner, new.signers, 3600, ep.address, setup(new, ep.address))[2:])
check("creation code fits the 49,152-byte limit", len(init) <= 49152, f"{len(init)} bytes")
salt = b"\7" * 32
where = dep.functions.addressOf(salt, Web3.keccak(init)).call()
run({"to": where, "value": 10**19})
check("funded while empty", len(w3.eth.get_code(where)) == 0 and bal(where) == 10**19)
cfg = sha(encode(["uint64", "address", "(address,bytes32)[]"], [0, new.owner, new.signers]))
dig = lambda h: sha(encode(["bytes32", "uint256", "address", "bytes32", "uint8", "uint192", "uint64", "uint256", "bytes32"],
                           [sha(b"XDC-HybridAccount-v3"), w3.eth.chain_id, where, cfg, USEROP, 0, 0, 0, h]))
factory = bytes.fromhex(dep.address[2:]) + bytes.fromhex(dep.encode_abi("deploy", [salt, init])[2:])
b0 = bal(sink.address)
r = submit(userop(where, new, pay, init=factory, digest=dig))
check("first operation deploys the wallet and pays", r.status == 1 and len(w3.eth.get_code(where)) > 0 and bal(sink.address) - b0 == 10**17, f"gas {r.gasUsed}")
check("it is the wallet that was signed for", at("HybridAccountV3", where).functions.owner().call() == new.owner)
check("deploying again returns the same wallet", dep.functions.deploy(salt, init).call() == where)
broken = init[:-1] + bytes([init[-1] ^ 1]) if init[-1] else init[:-200] + b"\xff" * 8 + init[-192:]
check("changed creation code never lands on that address", dep.functions.addressOf(salt, Web3.keccak(broken)).call() != where)
badinit = bytes.fromhex(creation("HybridAccountV3", new.owner, new.signers, 3600, NO_ENTRYPOINT, setup(new, ep.address))[2:])
check("a refused wallet reports why", "ClassicalAuthFailed" in error(lambda: dep.functions.deploy(salt, badinit).call({"gas": 25_000_000})))

print("\n4. receiving tokens")
nft, multi = deploy("N"), deploy("M")
check("ERC-721 safe transfer", run(nft.functions.mint(a.address, 1).build_transaction({"gas": 10**6})).status == 1 and nft.functions.ownerOf(1).call() == a.address)
check("ERC-1155", run(multi.functions.mint(a.address).build_transaction({"gas": 10**6})).status == 1 and multi.functions.balanceOf(a.address, 1).call() == 5)
check("ERC-1155 batch", run(multi.functions.many(a.address).build_transaction({"gas": 10**6})).status == 1)
move = (nft.address, 0, bytes.fromhex(nft.encode_abi("transferFrom", [a.address, stranger, 1])[2:]))
check("the wallet can send the NFT on", submit(userop(a.address, ks, [move])).status == 1 and nft.functions.ownerOf(1).call() == stranger)
si = lambda x: a.functions.supportsInterface(bytes.fromhex(x)).call()
check("ERC-165 answers", all(map(si, ("01ffc9a7", "150b7a02", "4e2312e0", "1626ba7e"))) and not si("ffffffff"))

print("\n5. one backup for every key")
ALL = list(SCHEMES)
words = wb.to_words(secret)
check("24 words give the secret back", len(words.split()) == 24 and wb.from_words(words.upper() + "  ") == secret)
many = [wb.new_secret() for _ in range(200)] + [b"\0" * 32, b"\xff" * 32]
check("also for 202 other secrets", all(wb.from_words(wb.to_words(x)) == x for x in many))


def fails(f, *args):
    try:
        f(*args)
        return False
    except ValueError:
        return True


wl = words.split()
check("a missing word is refused", fails(wb.from_words, " ".join(wl[:-1])))
check("an unknown word is refused", fails(wb.from_words, " ".join(["xdcxdc"] + wl[1:])))
x, y = wb.keyset(secret, ALL, [me] * 4), wb.keyset(wb.from_words(words), ALL, [me] * 4)
check("same words, same keys, all four schemes", x.owner == y.owner and x.signers == y.signers)
z = wb.keyset(secret, ALL, [me] * 4, index=1)
check("another index, all different keys", x.owner != z.owner and not {k.pk for k in x.pq} & {k.pk for k in z.pq})
m = b"m" * 32
check("derived SLH-DSA key signs and verifies", slhdsa.PublicKey.from_digest(y.pq[3].pk, slhdsa.sha2_128s).verify_pure(m, y.pq[3].sign(m)))
p = os.path.join(tempfile.mkdtemp(), "wallet.json")
wb.save(p, secret, "correct horse battery")
check("encrypted file round trip", wb.load(p, "correct horse battery") == secret)
check("file is private to the user", os.name == "nt" or stat.S_IMODE(os.stat(p).st_mode) == 0o600)
check("the secret is not in it", secret.hex() not in open(p).read() and wl[0] + " " + wl[1] not in open(p).read())
check("wrong password refused", fails(wb.load, p, "correct horse batterz"))
raw = open(p).read(); i = raw.rindex('"') - 1
open(p, "w").write(raw[:i] + ("0" if raw[i] != "0" else "1") + raw[i + 1:])
check("changed file refused", fails(wb.load, p, "correct horse battery"))
check("short password refused", fails(wb.save, p + "2", secret, "short"))
try:
    wb.save(p, secret, "correct horse battery"); kept = False
except FileExistsError:
    kept = True
check("an existing backup is never overwritten", kept)
back = wb.keyset(wb.from_words(words), ["ML-DSA-65"], [VER["ML-DSA-65"]])
b0 = bal(sink.address)
check("restored keys can spend from the wallet", submit(userop(a.address, back, pay)).status == 1 and bal(sink.address) - b0 == 10**17)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("failed: " + "; ".join(FAIL))
sys.exit(1 if FAIL else 0)
