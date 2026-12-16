// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./PQVerifiers.sol";

/// @title LeanXmssVerifier
/// @notice leanXMSS-Keccak256-144, the scheme of xOne net 5052: one Merkle tree of height
///         32 over one-time keys of 72 chains. Written from the formulas of leanVM
///         bindings-v0.23.0-beta.3. Key 36 bytes, signature 1,894 bytes, message 36 bytes
///         (here the 32-byte digest followed by "XDCW").
///
/// STATEFUL, read before use: each leaf may sign ONE message, ever. Two messages signed at
/// the same leaf let an attacker forge. A restored backup or a second device that reuses
/// the counter is enough, and this contract cannot detect it. Unaudited, tests only.
contract LeanXmssVerifier is IPQVerifier {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external pure returns (bool)
    {
        return _verify(pk, abi.encodePacked(digest, "XDCW"), sig);
    }

    /// The scheme itself, on a 36-byte message. Public so test vectors can reach it.
    function verifyMessage(bytes calldata pk, bytes calldata m, bytes calldata sig)
        external pure returns (bool)
    {
        return _verify(pk, m, sig);
    }

    function _verify(bytes calldata pk, bytes memory m, bytes calldata sig)
        private pure returns (bool)
    {
        if (pk.length != 36 || m.length != 36 || sig.length != 1894) return false;
        bytes18 p = bytes18(pk[18:36]);
        uint32 e = uint32(uint8(sig[0])) | (uint32(uint8(sig[1])) << 8)
            | (uint32(uint8(sig[2])) << 16) | (uint32(uint8(sig[3])) << 24);
        bytes18 d = bytes18(keccak256(abi.encodePacked(
            sig[4:22], p, pk[0:18], hex"001a", "leanXMSS:n18:h32:w4v72T147", m, e)));

        bytes memory ends = new bytes(72 * 18 + 32); // slack for the 32-byte stores
        uint256 sum;
        for (uint256 i; i < 72; ++i) {
            uint256 x = (uint8(d[i >> 2]) >> (6 - 2 * (i & 3))) & 3;
            sum += x;
            bytes18 v = bytes18(sig[22 + 18 * i:40 + 18 * i]);
            for (; x < 3; ++x) v = _th(p, 0, e, uint32(i), uint32(x), abi.encodePacked(v));
            assembly ("memory-safe") { mstore(add(add(ends, 32), mul(i, 18)), v) }
        }
        if (sum != 147) return false;
        assembly ("memory-safe") { mstore(ends, 1296) }

        bytes18 node = _th(p, 1, e, 0, 0, ends);
        for (uint256 l; l < 32; ++l) {
            bytes18 sib = bytes18(sig[1318 + 18 * l:1336 + 18 * l]);
            node = _th(p, 2, 0, uint32(l + 1), uint32(uint64(e) >> (l + 1)),
                (e >> l) & 1 == 1 ? abi.encodePacked(sib, node) : abi.encodePacked(node, sib));
        }
        return node == bytes18(pk[0:18]);
    }

    function _th(bytes18 p, uint8 t, uint32 a, uint32 b, uint32 c, bytes memory x)
        private pure returns (bytes18)
    {
        return bytes18(keccak256(abi.encodePacked(p, bytes9(0), t, a, b, c, x)));
    }
}
