// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HybridAccountCompact
/// @notice A payments-only wallet small enough to be created on chains whose RPC caps the fee of
///         one transaction. Same rule as HybridAccountV3: the ECDSA signature and EVERY listed
///         post-quantum signature must be valid. It has no signer changes, batches, contract calls
///         or ERC-1271, and it cannot check at creation that its keys work, so a client must
///         simulate a payment before funding it.
///
/// UNAUDITED, TESTNET ONLY.
///
/// Calldata is a packed list of 32-byte words, with no selector. Empty calldata is a deposit.
///   to, value, deadline, v, r, s, owner,
///   then per signer: verifier, key length, signature length, key bytes, signature bytes
/// The wallet stores only a hash of its signer set:
///   c = keccak(owner);  for each signer: c = keccak(c, verifier, keyLen, sigLen, keccak(key))
/// so leaving out, adding, swapping or resizing a signer gives a different hash.
///
/// A verifier gets key || signature || digest and must return exactly one word equal to 1. This is
/// the native format of the XDC / xOne precompiles. A missing precompile returns nothing: refused.
///
/// Reverts with one word: 1 expired, 2 wrong signer set, 3 ECDSA, 4 transfer failed, 16+i signer i.
/// The payment counter is storage slot 0.
contract HybridAccountCompact {
    bytes32 private immutable CONFIG;

    constructor(bytes32 config) {
        CONFIG = config;
    }

    fallback() external payable {
        bytes32 config = CONFIG;
        assembly {
            function fail(code) {
                mstore(0, code)
                revert(0, 32)
            }
            if iszero(calldatasize()) { stop() }
            if gt(timestamp(), calldataload(64)) { fail(1) }

            // digest = keccak("XDC-Compact-v1", chain id, this wallet, signer set, counter, to, value, deadline)
            let seq := sload(0)
            mstore(0, "XDC-Compact-v1")
            mstore(32, chainid())
            mstore(64, address())
            mstore(96, config)
            mstore(128, seq)
            calldatacopy(160, 0, 96)
            let digest := keccak256(0, 256)

            // ECDSA: digest, v, r, s. ecrecover returns nothing when the signature is malformed.
            mstore(0, digest)
            calldatacopy(32, 96, 96)
            let ok := staticcall(gas(), 1, 0, 128, 0, 32)
            let owner := calldataload(192)
            if iszero(and(eq(returndatasize(), 32), eq(mload(0), owner))) { fail(3) }

            mstore(0, owner)
            let c := keccak256(0, 32)
            let i := 16
            for { let p := 224 } lt(p, calldatasize()) { i := add(i, 1) } {
                let keyLen := calldataload(add(p, 32))
                let sigLen := calldataload(add(p, 64))
                // Bounding both keeps the sums below from wrapping.
                if or(gt(keyLen, 0xffff), gt(sigLen, 0xffff)) { fail(2) }
                let len := add(keyLen, sigLen)
                calldatacopy(160, add(p, 96), len)
                mstore(add(160, len), digest)
                mstore(0, c)
                calldatacopy(32, p, 96)
                mstore(128, keccak256(160, keyLen))
                c := keccak256(0, 160)
                ok := staticcall(gas(), mload(32), 160, add(len, 32), 0, 32)
                if iszero(and(and(ok, eq(returndatasize(), 32)), eq(mload(0), 1))) { fail(i) }
                p := add(add(p, 96), len)
            }
            if or(iszero(eq(c, config)), eq(i, 16)) { fail(2) }

            sstore(0, add(seq, 1)) // before the transfer, so a re-entrant call sees a used counter
            if iszero(call(gas(), calldataload(0), calldataload(32), 0, 0, 0, 0)) { fail(4) }
            stop()
        }
    }
}
