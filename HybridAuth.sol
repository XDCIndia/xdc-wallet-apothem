// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./PQVerifiers.sol";

/// The signer-set types and the one signature check of HybridAccountV3, as a library so that
/// HybridAccountV4, its recovery modules and PQSafeModule all apply the same AND rule:
/// the ECDSA owner AND every post-quantum signer must sign, in order, over the same digest.
/// HybridAccountV3 keeps its own copy and is unchanged.

struct Signer {
    IPQVerifier verifier;
    bytes32 keyHash; // keccak256 of the exact key bytes given to the verifier
}

struct PQSig {
    bytes key;
    bytes sig;
}

/// One ECDSA signature and one entry per signer, in signer order.
struct Sigs {
    uint8 v;
    bytes32 r;
    bytes32 s;
    PQSig[] pq;
}

error BadSignerSet();
error WrongSignatureCount();
error NonCanonicalSignature();
error WrongKey(uint256 signer);
error ClassicalAuthFailed();
error QuantumAuthFailed(uint256 signer);

library HybridAuth {
    uint256 internal constant MAX_SIGNERS = 4;
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    function configHash(address owner_, Signer[] memory set) internal pure returns (bytes32) {
        return sha256(abi.encode(owner_, set));
    }

    /// A usable set: an owner, 1 to 4 signers whose verifiers have code, no key twice.
    function checkSet(address owner_, Signer[] memory set) internal view {
        if (owner_ == address(0) || set.length == 0 || set.length > MAX_SIGNERS) revert BadSignerSet();
        for (uint256 i; i < set.length; ++i) {
            if (address(set[i].verifier).code.length == 0) revert BadSignerSet();
            for (uint256 j; j < i; ++j) {
                if (set[i].keyHash == set[j].keyHash) revert BadSignerSet();
            }
        }
    }

    /// Reverts unless the ECDSA owner and every signer signed `h`.
    function verifyAll(address owner_, Signer[] memory set, bytes32 h, Sigs memory g) internal view {
        if (g.pq.length != set.length) revert WrongSignatureCount();
        if ((g.v != 27 && g.v != 28) || uint256(g.s) > HALF_ORDER) revert NonCanonicalSignature();
        if (ecrecover(h, g.v, g.r, g.s) != owner_) revert ClassicalAuthFailed();
        for (uint256 i; i < set.length; ++i) {
            if (keccak256(g.pq[i].key) != set[i].keyHash) revert WrongKey(i);
            if (!set[i].verifier.verify(g.pq[i].key, h, g.pq[i].sig)) revert QuantumAuthFailed(i);
        }
    }
}
