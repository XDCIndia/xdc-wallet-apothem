"""Shared helpers for the live-chain scripts."""
import json, os, secrets
import solcx
from eth_account import Account
from eth_keys import keys as ek
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def compile_all(here, files):
    solcx.set_solc_version("0.8.30")
    out = solcx.compile_standard({
        "language": "Solidity",
        "sources": {f: {"urls": [os.path.join(here, f)]} for f in files},
        "settings": {"optimizer": {"enabled": True, "runs": 200}, "viaIR": True,
                     "evmVersion": "cancun",
                     "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object",
                                                     "evm.deployedBytecode.object"]}}},
    }, allow_paths=here)
    return {n: v for f in out["contracts"].values() for n, v in f.items()}


def new_owner():
    k = ek.PrivateKey(secrets.token_bytes(32))
    return k, k.public_key.to_checksum_address()


def ecdsa_sign(k, h):
    s = k.sign_msg_hash(h)
    r_, s_, v_ = s.r, s.s, s.v
    if s_ > ORDER // 2:
        s_, v_ = ORDER - s_, 1 - v_
    return v_ + 27, r_.to_bytes(32, "big"), s_.to_bytes(32, "big")


class Live:
    def __init__(self, rpc, keyfile, art):
        self.w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 60}))
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.acct = Account.from_key(json.load(open(keyfile))["relayer_sk"])
        self.me, self.art = self.acct.address, art
        print(f"chain {self.w3.eth.chain_id} head {self.w3.eth.block_number} "
              f"relayer balance {self.w3.from_wei(self.w3.eth.get_balance(self.me), 'ether')}")

    def send(self, label, tx, gas, value=0):
        tx = dict(tx, chainId=self.w3.eth.chain_id, gas=gas, gasPrice=self.w3.eth.gas_price,
                  value=value, nonce=self.w3.eth.get_transaction_count(self.me, "pending"))
        h = self.w3.eth.send_raw_transaction(self.acct.sign_transaction(tx).raw_transaction)
        r = self.w3.eth.wait_for_transaction_receipt(h, timeout=180)
        print(f"  {label}: status {r.status}, gas {r.gasUsed}, block {r.blockNumber}, tx 0x{bytes(h).hex()}")
        return r

    # Chains with per-byte state gas (the xOne nets) need far more than 12M: set DEPLOY_GAS.
    def deploy(self, name, *args, gas=int(os.environ.get("DEPLOY_GAS", 12_000_000)), must=True):
        a = self.art[name]
        c = self.w3.eth.contract(abi=a["abi"], bytecode=a["evm"]["bytecode"]["object"])
        data = c.constructor(*args).data_in_transaction
        r = self.send(f"deploy {name}", {"data": data}, gas)
        if must:
            assert r.status == 1, name
        return self.w3.eth.contract(address=r.contractAddress, abi=a["abi"]) if r.status else None

    def call(self, label, fn, gas=3_000_000):
        return self.send(label, {"to": fn.address, "data": fn._encode_transaction_data()}, gas)
