"""Verify that a deployed MLDSA65Adapter really uses the key it advertises.

The adapter hashes a RAW 1,952-byte FIPS 204 public key into `pkHash`, but the
verifier it calls uses a 40,320-byte EXPANSION of a key held in two SSTORE2
blobs. Nothing on-chain binds the two: an adapter can advertise Alice's key and
verify against Mallory's. Proving they match needs the expansion redone, which
is far too expensive on-chain -- so it has to be done here, off-chain, before a
deployment is trusted.

  python verify_deployment.py <rpc> <adapter_address> <raw_pk_hex_or_file>

Exit 0 only if the adapter is genuinely bound to that raw key.
"""
import json, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))

from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
from Crypto.Hash import keccak
from expand65 import blob

HALF = 20160
ART = json.load(open(REPO / 'artifacts.json'))


def kec(b):
    k = keccak.new(digest_bits=256)
    k.update(b)
    return k.digest()


def check(w3, adapter_addr, raw_pk, art=ART, say=print):
    """Returns a list of problems. Empty means the adapter really uses this key."""
    ad = w3.eth.contract(address=Web3.to_checksum_address(adapter_addr), abi=art['MLDSA65Adapter']['abi'])
    say(f'adapter   {adapter_addr}')
    say(f'raw pk    {len(raw_pk)} bytes')
    # 1. the raw key must be the right size for ML-DSA-65
    if len(raw_pk) != 1952:
        return [f'raw public key is {len(raw_pk)} bytes, expected 1952']
    fail = []
    # 2. the adapter's advertised label must be this key
    if ad.functions.pkHash().call() != kec(raw_pk):
        fail.append('pkHash does not match this raw public key')
    else:
        say('  [ok] the adapter advertises this key')
    # 3. the stored halves must be this key's expansion
    stored = b''
    for i, p in enumerate((ad.functions.half0().call(), ad.functions.half1().call())):
        code = bytes(w3.eth.get_code(p))
        if not code:
            return fail + [f'pointer {i} holds no code']
        stored += code[1:]              # SSTORE2 writes a leading STOP byte
    expected = blob(raw_pk)             # re-derive the expansion locally
    say(f'stored    {len(stored)} bytes, re-derived {len(expected)} bytes')
    if len(stored) != 2 * HALF:
        fail.append(f'stored blob is {len(stored)} bytes, expected {2 * HALF}')
    elif stored != expected:
        diff = [i for i, (a, b) in enumerate(zip(stored, expected)) if a != b]
        fail.append('stored key is NOT the expansion of this raw key '
                    f'({len(diff)} bytes differ, first at offset {diff[0]})')
    else:
        say('  [ok] the stored key IS the expansion of this raw key')
    return fail


if __name__ == '__main__':
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    rpc, adapter_addr, pk_arg = sys.argv[1:]
    raw_hex = Path(pk_arg).read_text().strip() if Path(pk_arg).exists() else pk_arg
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={'timeout': 60}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    problems = check(w3, adapter_addr, bytes.fromhex(raw_hex.removeprefix('0x')))
    print()
    if problems:
        print('RESULT: DO NOT TRUST THIS DEPLOYMENT')
        for f in problems:
            print(f'  - {f}')
        sys.exit(1)
    print('RESULT: the adapter is genuinely bound to this public key.')
