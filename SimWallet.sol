// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {HybridAccountV3} from "./HybridAccountV3.sol";
import {PrecompileVerifier, IPQVerifier} from "./PQVerifiers.sol";

/// Dry run of a whole wallet life inside ONE eth_call, for chains where we hold no
/// funded key: deploy verifiers and wallet, pay, then try a tampered and a replayed
/// payment. The two halves can run in separate calls: these chains cap one transaction
/// near 16.7M gas, less than four Falcon-1024 checks. Nothing is stored. Never deploy this.
contract SimWallet {
    struct Scheme {
        address existing; // an already deployed verifier, or 0 to wrap `precompile`
        address precompile;
        uint256 pk;
        uint256 sig;
        uint8 layout;
    }

    struct Out {
        address wallet;
        bool deployed;
        bytes deployError;
        bool paid;
        uint256 payGas;
        bool[] tamperedRefused;
        bool replayRefused;
        bytes payError;
        uint256 gasBeforePay;
    }

    constructor(Scheme[] memory sc, address owner, bytes32[] memory keyHash,
                HybridAccountV3.Sigs memory proof, HybridAccountV3.Call memory c,
                HybridAccountV3.Auth memory a, bool tamper, bool pay) payable {
        HybridAccountV3.Signer[] memory set = new HybridAccountV3.Signer[](sc.length);
        for (uint256 i; i < sc.length; ++i) {
            address v = sc[i].existing;
            if (v == address(0)) {
                v = address(new PrecompileVerifier("sim", sc[i].precompile, sc[i].pk, sc[i].sig,
                    PrecompileVerifier.Layout(sc[i].layout), 0));
            }
            set[i] = HybridAccountV3.Signer(IPQVerifier(v), keyHash[i]);
        }
        Out memory o;
        o.tamperedRefused = new bool[](sc.length);
        try new HybridAccountV3(owner, set, 0, address(0), proof) returns (HybridAccountV3 w) {
            o.deployed = true;
            o.wallet = address(w);
            if (msg.value != 0) payable(address(w)).transfer(msg.value);
            for (uint256 i; tamper && i < sc.length; ++i) {
                a.sigs.pq[i].sig[50] ^= 0x01;
                try w.execute(c, a) {} catch { o.tamperedRefused[i] = true; }
                a.sigs.pq[i].sig[50] ^= 0x01;
            }
            if (pay) (o.paid, o.payGas, o.payError, o.replayRefused, o.gasBeforePay) = _pay(w, c, a);
        } catch (bytes memory e) {
            o.deployError = e;
        }
        bytes memory r = abi.encode(o);
        assembly { return(add(r, 0x20), mload(r)) }
    }

    function _pay(HybridAccountV3 w, HybridAccountV3.Call memory c, HybridAccountV3.Auth memory a)
        private returns (bool paid, uint256 used, bytes memory err, bool replayRefused, uint256 g)
    {
        uint256 before = c.target.balance;
        g = gasleft();
        try w.execute(c, a) {
            used = g - gasleft();
            paid = c.target.balance == before + c.value;
        } catch (bytes memory e) { err = e; }
        // only meaningful after a payment that worked; a replay fails at ECDSA, so it is cheap
        if (paid) { try w.execute(c, a) {} catch { replayRefused = true; } }
    }
}
