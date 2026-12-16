"""XDC Apothem hybrid-wallet acceptance run (ECDSA + ML-DSA-65).

Run on your own machine. Keys are generated and kept locally in keys/keys.json.
Never paste that file, or any private key, into an AI tool.

  python apothem_run.py setup              # make disposable keys, print the relayer address to fund
  python apothem_run.py deploy             # deploy helper, verifier, key, adapter, wallet; deposit test XDC
  python apothem_run.py test               # valid withdrawal + negative cases
  python apothem_run.py restore --keys /path/to/backup/keys.json   # on a clean device
  python apothem_run.py report             # write results.md from state.json

Add --local to any command for a dry run on an in-process EVM instead of Apothem.
"""
import argparse, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parent.parent))  # wallet.py from the repository root
from web3 import Web3
from eth_account import Account
from Crypto.Hash import keccak
from coincurve import PrivateKey as CCKey, PublicKey as CCPub
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from wallet import Payment, sign
from expand65 import blob
from verify_deployment import check

HERE = Path(__file__).resolve().parent
ART = json.load(open(HERE / 'artifacts.json'))
HELPER_RUNTIME = bytes.fromhex(open(HERE / 'f1600_helper_runtime.hex').read().strip().removeprefix('0x'))
HELPER_HASH = ART['_meta']['F1600_helper_codehash']
OK = bytes.fromhex('024ad318')
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
GAS_DEPLOY, GAS_EXEC = 12_000_000, 3_000_000


def kec(b):
    k = keccak.new(digest_bits=256); k.update(b); return k.digest()


def xdc(addr):
    return 'xdc' + addr[2:]


class Ctx:
    def __init__(self, a):
        self.a = a
        self.state_path = Path(a.state)
        self.state = json.load(open(self.state_path)) if self.state_path.exists() else {'txs': [], 'tests': []}
        if a.local:
            from web3 import EthereumTesterProvider
            self.w3 = Web3(EthereumTesterProvider())
        else:
            from web3.middleware import ExtraDataToPOAMiddleware
            self.w3 = Web3(Web3.HTTPProvider(a.rpc, request_kwargs={'timeout': 60}))
            # XDC is proof-of-authority: block headers carry long extraData (signer data)
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)

    def save(self):
        json.dump(self.state, open(self.state_path, 'w'), indent=2)

    def keys(self, path=None):
        k = json.load(open(path or self.a.keys))
        relayer = Account.from_key(k['relayer_sk'])
        owner_sk = ec.derive_private_key(int(k['owner_sk'], 16), ec.SECP256K1())
        pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(k['mldsa65_seed']))
        return relayer, owner_sk, pq

    def send(self, relayer, label, tx, gas):
        w3 = self.w3
        tx = dict(tx, chainId=w3.eth.chain_id, gas=gas, gasPrice=w3.eth.gas_price,
                  nonce=w3.eth.get_transaction_count(relayer.address, 'pending'))
        tx.setdefault('value', 0)
        signed = relayer.sign_transaction(tx)
        h = w3.eth.send_raw_transaction(signed.raw_transaction)
        r = w3.eth.wait_for_transaction_receipt(h, timeout=300)
        rec = {'label': label, 'tx': h.hex() if h.hex().startswith('0x') else '0x' + h.hex(), 'status': r.status,
               'gasUsed': r.gasUsed, 'block': r.blockNumber, 'contract': r.contractAddress}
        self.state['txs'].append(rec); self.save()
        print(f"  {label}: status {r.status}, gas {r.gasUsed}, tx {rec['tx']}")
        return r

    def deploy(self, relayer, name, *args):
        c = self.w3.eth.contract(abi=ART[name]['abi'], bytecode=ART[name]['bytecode'])
        tx = c.constructor(*args).build_transaction({'from': relayer.address, 'gas': GAS_DEPLOY, 'gasPrice': 0, 'nonce': 0, 'chainId': 1})
        r = self.send(relayer, f'deploy {name}', {'data': tx['data']}, GAS_DEPLOY)
        if r.status != 1:
            sys.exit(f'{name} deployment failed')
        return self.w3.eth.contract(address=r.contractAddress, abi=ART[name]['abi'])


def cmd_setup(c):
    p = Path(c.a.keys)
    if p.exists():
        sys.exit(f'{p} already exists; refusing to overwrite')
    p.parent.mkdir(parents=True, exist_ok=True)
    relayer = Account.create()
    owner = ec.generate_private_key(ec.SECP256K1())
    pq = mldsa.MLDSA65PrivateKey.generate()
    json.dump({'note': 'DISPOSABLE APOTHEM TEST KEYS. Do not fund on mainnet. Do not share with AI tools.',
               'relayer_sk': relayer.key.hex(), 'owner_sk': f'{owner.private_numbers().private_value:064x}',
               'mldsa65_seed': pq.private_bytes_raw().hex()}, open(p, 'w'), indent=2)
    os.chmod(p, 0o600)
    print(f'Keys written to {p} (mode 600). Copy it to a USB stick or second device now as the backup for the restore test.')
    print(f'Fund this relayer address with test XDC from the Apothem faucet:\n  {relayer.address}\n  {xdc(relayer.address)}')
    if c.a.local:
        c.w3.eth.send_transaction({'from': c.w3.eth.accounts[0], 'to': relayer.address, 'value': 10**21})
        print('  (local: funded from the test account)')


def cmd_deploy(c):
    w3 = c.w3; relayer, owner_sk, pq = c.keys()
    cid = w3.eth.chain_id; gl = w3.eth.get_block('latest').gasLimit
    print(f'chain id {cid}, block gas limit {gl}, relayer balance {w3.from_wei(w3.eth.get_balance(relayer.address), "ether")} XDC')
    expect = int(c.a.expect_chain)
    if not c.a.local and expect and cid != expect:
        sys.exit(f'chain id {cid} is not the expected chain {expect} (use --expect-chain)')
    if gl < 10_000_000:
        sys.exit('block gas limit too low for the 8.7M-gas key registration')
    # 1. Keccak-f[1600] helper, pinned by code hash
    init = bytes.fromhex('61') + len(HELPER_RUNTIME).to_bytes(2, 'big') + bytes.fromhex('8061000b5f395ff3') + HELPER_RUNTIME
    r = c.send(relayer, 'deploy F1600 helper', {'data': init}, GAS_DEPLOY)
    if r.status != 1:
        sys.exit('helper deployment failed: Apothem may not support PUSH0 (Shanghai) yet')
    helper = r.contractAddress
    if '0x' + kec(bytes(w3.eth.get_code(helper))).hex() != HELPER_HASH:
        sys.exit('helper code hash mismatch')
    zk = c.deploy(relayer, 'ZKNOX_dilithium65', helper)
    # 2. Register the expanded ML-DSA-65 key (expanded locally by expand65.py from the raw FIPS 204 key)
    raw = pq.public_key().public_bytes_raw()
    data = blob(raw)
    ptr = zk.functions.setKey(data).call({'from': relayer.address, 'gas': GAS_DEPLOY})
    tx = zk.functions.setKey(data).build_transaction({'from': relayer.address, 'gas': GAS_DEPLOY, 'gasPrice': 0, 'nonce': 0, 'chainId': 1})
    if c.send(relayer, 'ZKNOX setKey (expanded ML-DSA-65 key)', {'to': zk.address, 'data': tx['data']}, GAS_DEPLOY).status != 1:
        sys.exit('setKey failed')
    # 3. Check the verifier with a fresh signature before anything is funded
    probe = os.urandom(32)
    if zk.functions.verify(ptr, probe, pq.sign(probe)).call() != OK:
        sys.exit('verifier does not accept a fresh signature for the registered key; stop')
    if zk.functions.verify(ptr, probe, pq.sign(os.urandom(32))).call() == OK:
        sys.exit('verifier accepts a signature over a different message; stop')
    p0, p1 = Web3.to_checksum_address(ptr[:20]), Web3.to_checksum_address(ptr[20:40])
    adapter = c.deploy(relayer, 'MLDSA65Adapter', zk.address, raw, p0, p1)
    # 4. Nothing on chain ties the stored key to the advertised one, so compare them here
    problems = check(w3, adapter.address, raw)
    if problems:
        sys.exit('adapter check failed, nothing was funded: ' + '; '.join(problems))
    pub = CCKey(owner_sk.private_numbers().private_value.to_bytes(32, 'big')).public_key.format(False)
    owner = Web3.to_checksum_address(kec(pub[1:])[-20:])
    wallet = c.deploy(relayer, 'HybridAccount', owner, adapter.address, raw)
    c.send(relayer, 'deposit test XDC into wallet', {'to': wallet.address, 'value': w3.to_wei(c.a.deposit, 'ether')}, 100_000)
    c.state.update(chain_id=cid, helper=helper, verifier=zk.address, key_pointers=[p0, p1], adapter=adapter.address,
                   wallet=wallet.address, owner=owner, relayer=relayer.address, recipient=Account.create().address)
    c.save()
    print(f'wallet {wallet.address} ({xdc(wallet.address)}), verifier {zk.address}, adapter {adapter.address}')


def wallet_ctx(c, keys_path=None):
    relayer, owner_sk, pq = c.keys(keys_path)
    w = c.w3.eth.contract(address=c.state['wallet'], abi=ART['HybridAccount']['abi'])
    pub = CCKey(owner_sk.private_numbers().private_value.to_bytes(32, 'big')).public_key.format(False)
    return relayer, owner_sk, pq, w, pub


def make(c, w, pub, ec_key, pq_key, to, amount, deadline, chain=None):
    p = Payment(chain or c.w3.eth.chain_id, bytes.fromhex(w.address[2:]), w.functions.nonce().call(),
                bytes.fromhex(to[2:]), amount, deadline)
    r, s, sig = sign(p, ec_key, pq_key)
    v = 27
    for cand in (27, 28):
        try:
            if CCPub.from_signature_and_message(r.to_bytes(32, 'big') + s.to_bytes(32, 'big') + bytes([cand - 27]), p.digest(), hasher=None).format(False) == pub:
                v = cand
        except Exception:
            pass
    return [p, v, r, s, sig]


def execute(c, relayer, w, label, p, v, r, s, sig):
    st = lambda: (w.functions.nonce().call(), c.w3.eth.get_balance(w.address), c.w3.eth.get_balance(c.state['recipient']))
    before = st()
    tx = w.functions.execute((Web3.to_checksum_address(p.recipient), p.amount, p.deadline, p.data), v,
                             r.to_bytes(32, 'big'), s.to_bytes(32, 'big'), sig).build_transaction(
        {'from': relayer.address, 'gas': GAS_EXEC, 'gasPrice': 0, 'nonce': 0, 'chainId': 1})
    rc = c.send(relayer, label, {'to': w.address, 'data': tx['data']}, GAS_EXEC)
    after = st()
    return rc, before, after


def run_case(c, relayer, w, name, args, expect_ok):
    rc, b, a = execute(c, relayer, w, name, *args)
    if expect_ok:
        ok = rc.status == 1 and a[0] == b[0] + 1 and a[2] - b[2] == args[0].amount and b[1] - a[1] == args[0].amount
    else:
        ok = rc.status == 0 and a[0] == b[0] and a[1] == b[1] and a[2] == b[2]
    c.state['tests'].append({'case': name, 'result': 'PASS' if ok else 'FAIL', 'tx': c.state['txs'][-1]['tx'],
                             'gasUsed': rc.gasUsed, 'nonce_before_after': [b[0], a[0]],
                             'wallet_balance_before_after': [str(b[1]), str(a[1])],
                             'recipient_balance_before_after': [str(b[2]), str(a[2])]})
    c.save(); print(f"  -> {'PASS' if ok else 'FAIL'}")


def cmd_test(c):
    relayer, owner_sk, pq, w, pub = wallet_ctx(c)
    to = c.state['recipient']; amt = c.w3.to_wei(c.a.amount, 'ether')
    now = c.w3.eth.get_block('latest').timestamp; dl = now + 3600
    first = make(c, w, pub, owner_sk, pq, to, amt, dl)
    run_case(c, relayer, w, 'Valid withdrawal, both signatures', first, True)
    run_case(c, relayer, w, 'Replay of the first withdrawal (same signatures)', first, False)
    good = make(c, w, pub, owner_sk, pq, to, amt, dl)
    wrong_pq = make(c, w, pub, owner_sk, mldsa.MLDSA65PrivateKey.generate(), to, amt, dl)
    run_case(c, relayer, w, 'ECDSA key alone (PQ signature from another key)', [good[0], good[1], good[2], good[3], wrong_pq[4]], False)
    wrong_ec = make(c, w, pub, ec.generate_private_key(ec.SECP256K1()), pq, to, amt, dl)
    run_case(c, relayer, w, 'ML-DSA key alone (ECDSA signature from another key)', [good[0], 27, wrong_ec[2], wrong_ec[3], good[4]], False)
    run_case(c, relayer, w, 'PQ signature missing', [good[0], good[1], good[2], good[3], b''], False)
    run_case(c, relayer, w, 'Expired request', make(c, w, pub, owner_sk, pq, to, amt, now - 1), False)
    run_case(c, relayer, w, 'Wrong-chain signature (chain 50)', make(c, w, pub, owner_sk, pq, to, amt, dl, chain=50), False)
    run_case(c, relayer, w, 'High-s ECDSA variant', [good[0], 55 - good[1], good[2], N - good[3], good[4]], False)


def cmd_restore(c):
    relayer, owner_sk, pq, w, pub = wallet_ctx(c, c.a.keys)
    to = c.state['recipient']; amt = c.w3.to_wei(c.a.amount, 'ether')
    dl = c.w3.eth.get_block('latest').timestamp + 3600
    run_case(c, relayer, w, 'Restored keys on clean device: fresh withdrawal', make(c, w, pub, owner_sk, pq, to, amt, dl), True)


def cmd_report(c):
    s = c.state; m = ART['_meta']
    lines = ['# Apothem hybrid wallet test results', '',
             f"- Wallet commit: {m['HybridAccount_source']}", f"- Verifier: {m['ZKNOX_source']}",
             f"- Compiler: solc {m['solc']}, viaIR, optimizer runs {m['optimizer_runs']}, EVM {m['evmVersion']}",
             f"- Chain ID: {s.get('chain_id')}", '',
             '| Contract | Address |', '| --- | --- |']
    for k in ('wallet', 'adapter', 'verifier', 'helper', 'owner', 'relayer', 'recipient'):
        if k in s:
            lines.append(f'| {k} | {s[k]} |')
    lines += ['', '| Case | Result | Gas | Nonce before → after | Tx |', '| --- | --- | --- | --- | --- |']
    for t in s['tests']:
        lines.append(f"| {t['case']} | {t['result']} | {t['gasUsed']:,} | {t['nonce_before_after'][0]} → {t['nonce_before_after'][1]} | {t['tx']} |")
    lines += ['', '| Deployment step | Gas | Tx |', '| --- | --- | --- |']
    for t in s['txs']:
        if not t['label'].startswith(('Valid', 'Replay', 'ECDSA', 'ML-DSA', 'PQ', 'Expired', 'Wrong', 'High', 'Restored')):
            lines.append(f"| {t['label']} | {t['gasUsed']:,} | {t['tx']} |")
    Path('results.md').write_text('\n'.join(lines) + '\n'); print('wrote results.md')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('command', choices=['setup', 'deploy', 'test', 'restore', 'report', 'all'])
    ap.add_argument('--rpc', default='https://erpc.apothem.network')
    ap.add_argument('--keys', default='keys/keys.json')
    ap.add_argument('--state', default='state.json')
    ap.add_argument('--deposit', default='2', help='test XDC to deposit')
    ap.add_argument('--amount', default='0.1', help='test XDC per withdrawal')
    ap.add_argument('--local', action='store_true', help='dry run on an in-process EVM')
    ap.add_argument('--expect-chain', default='51', help='chain id to require (0 = any)')
    a = ap.parse_args()
    c = Ctx(a)
    if a.command == 'all':  # one process: needed for --local, where the EVM lives in memory
        for f in (cmd_setup, cmd_deploy, cmd_test, cmd_restore, cmd_report):
            print(f'== {f.__name__[4:]}'); f(c)
        sys.exit(0)
    {'setup': cmd_setup, 'deploy': cmd_deploy, 'test': cmd_test, 'restore': cmd_restore, 'report': cmd_report}[a.command](c)
