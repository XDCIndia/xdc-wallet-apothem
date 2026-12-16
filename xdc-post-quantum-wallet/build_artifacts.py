"""Rebuilds the HybridAccount entry of artifacts.json from ../HybridAccount.sol.

The other entries are third-party or unchanged and are left alone.
  python build_artifacts.py          # write
  python build_artifacts.py --check  # exit 1 if artifacts.json is out of date
"""
import hashlib, json, sys
from pathlib import Path
import solcx

HERE = Path(__file__).resolve().parent
P = HERE / 'artifacts.json'
art = json.load(open(P))
m = art['_meta']
src = (HERE.parent / 'HybridAccount.sol').read_bytes().replace(b'\r\n', b'\n')
solcx.set_solc_version(m['solc'])
out = solcx.compile_standard({
    'language': 'Solidity', 'sources': {'HybridAccount.sol': {'content': src.decode()}},
    'settings': {'optimizer': {'enabled': True, 'runs': m['optimizer_runs']}, 'viaIR': m['viaIR'],
                 'evmVersion': m['evmVersion'],
                 'outputSelection': {'*': {'*': ['abi', 'evm.bytecode.object']}}}})
c = out['contracts']['HybridAccount.sol']['HybridAccount']
new = {'abi': c['abi'], 'bytecode': '0x' + c['evm']['bytecode']['object']}
old = art['HybridAccount']
if old['bytecode'].startswith('0x') is False:
    new['bytecode'] = new['bytecode'][2:]
label = 'HybridAccount.sol in this repository, SHA-256 ' + hashlib.sha256(src).hexdigest()
if '--check' in sys.argv:
    sys.exit(0 if old == new and m['HybridAccount_source'] == label else 'artifacts.json does not match HybridAccount.sol')
art['HybridAccount'], m['HybridAccount_source'] = new, label
text = P.read_text()
P.write_text(json.dumps(art, indent=1 if text.startswith('{\n ') else None) + ('\n' if text.endswith('\n') else ''))
print(f"HybridAccount: {len(new['bytecode']) // 2} bytes of creation code")
