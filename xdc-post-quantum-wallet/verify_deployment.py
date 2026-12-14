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

REPO = Path.home() / 'pqwallet/repo/xdc-post-quantum-wallet'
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


rpc, adapter_addr, pk_arg = sys.argv[1], sys.argv[2], sys.argv[3]
raw_hex = Path(pk_arg).read_text().strip() if Path(pk_arg).exists() else pk_arg
raw_pk = bytes.fromhex(raw_hex.removeprefix('0x'))

w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={'timeout': 60}))
w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
ad = w3.eth.contract(address=Web3.to_checksum_address(adapter_addr),
                     abi=ART['MLDSA65Adapter']['abi'])

print(f'adapter   {adapter_addr}')
print(f'raw pk    {len(raw_pk)} bytes')
fail = []

# 1. the raw key must be the right size for ML-DSA-65
if len(raw_pk) != 1952:
    fail.append(f'raw public key is {len(raw_pk)} bytes, expected 1952')

# 2. the adapter's advertised label must be this key
on_chain = ad.functions.pkHash().call()
want = kec(raw_pk)
print(f'pkHash    on-chain {on_chain.hex()}')
print(f'          expected {want.hex()}')
if on_chain != want:
    fail.append('pkHash does not match this raw public key')
else:
    print('  [ok] the adapter advertises this key')

# 3. THE CHECK NOBODY DOES: the stored halves must be this key's expansion
half0, half1 = ad.functions.half0().call(), ad.functions.half1().call()
print(f'pointers  {half0} {half1}')
stored = b''
for i, p in enumerate((half0, half1)):
    code = bytes(w3.eth.get_code(p))
    if not code:
        fail.append(f'pointer {i} holds no code')
        break
    stored += code[1:]              # SSTORE2 writes a leading STOP byte
else:
    expected = blob(raw_pk)         # re-derive the expansion locally
    print(f'stored    {len(stored)} bytes, re-derived {len(expected)} bytes')
    if len(stored) != 2 * HALF:
        fail.append(f'stored blob is {len(stored)} bytes, expected {2*HALF}')
    elif stored != expected:
        n = sum(a != b for a, b in zip(stored, expected))
        first = next(i for i, (a, b) in enumerate(zip(stored, expected)) if a != b)
        fail.append(f'stored key is NOT the expansion of this raw key '
                    f'({n} bytes differ, first at offset {first})')
    else:
        print('  [ok] the stored key IS the expansion of this raw key')

print()
if fail:
    print('RESULT: DO NOT TRUST THIS DEPLOYMENT')
    for f in fail:
        print(f'  - {f}')
    sys.exit(1)
print('RESULT: the adapter is genuinely bound to this public key.')
