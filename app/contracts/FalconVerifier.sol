// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./PQVerifiers.sol";

/// @title FalconVerifier
/// @notice Falcon-512 and Falcon-1024 (NIST round 3) in plain Solidity, for chains with
///         no Falcon precompile. Same byte format as the xOne nets 5053 and 5061:
///         key = logn || n 14-bit coefficients (897 / 1,793 bytes);
///         signature = 0x20|logn || salt (40) || compressed s2, zero padded (666 / 1,280).
///         FIPS 206 is not final, so this format may change. Unaudited, not optimised.
contract FalconVerifier is IPQVerifier {
    uint256 private constant Q = 12289;
    uint256 public immutable logn;
    uint256 private immutable n;
    uint256 private immutable bound; // floor(beta^2)
    uint256 private immutable pkLength;
    uint256 private immutable sigLength;

    constructor(uint256 logn_) {
        require(logn_ == 9 || logn_ == 10, "logn");
        logn = logn_;
        n = 1 << logn_;
        (bound, pkLength, sigLength) = logn_ == 9
            ? (uint256(34034726), uint256(897), uint256(666))
            : (uint256(70265242), uint256(1793), uint256(1280));
    }

    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool)
    {
        if (pk.length != pkLength || sig.length != sigLength) return false;
        if (uint8(pk[0]) != logn || uint8(sig[0]) != (0x20 | logn)) return false;
        (bool ok, uint256[] memory h) = _decodeKey(pk);
        if (!ok) return false;
        uint256[] memory s2;
        uint256 norm;
        (ok, s2, norm) = _decompress(sig);
        if (!ok) return false;
        uint256[] memory c = _hashToPoint(abi.encodePacked(sig[1:41], digest));

        uint256 psi = _pow(11, (Q - 1) / (2 * n)); // 11 generates Z_q^*
        uint256[] memory w = _table(psi);
        _ntt(h, w);
        _ntt(s2, w);
        assembly ("memory-safe") {
            let d := sub(s2, h)
            let p := add(h, 32)
            for { let e := add(p, shl(5, mload(h))) } lt(p, e) { p := add(p, 32) } {
                mstore(p, mulmod(mload(p), mload(add(p, d)), 12289))
            }
        }
        _intt(h, _table(_pow(psi, Q - 2)));
        assembly ("memory-safe") { // s1 = c - s2 * h, centred
            let d := sub(c, h)
            let p := add(h, 32)
            for { let e := add(p, shl(5, mload(h))) } lt(p, e) { p := add(p, 32) } {
                let x := addmod(mload(add(p, d)), sub(12289, mload(p)), 12289)
                if gt(x, 6144) { x := sub(12289, x) }
                norm := add(norm, mul(x, x))
            }
        }
        return norm <= bound;
    }

    function _decodeKey(bytes calldata pk) private view returns (bool ok, uint256[] memory h) {
        h = new uint256[](n);
        assembly ("memory-safe") {
            ok := 1
            let p := add(h, 32)
            let bit := 8
            for { let e := add(p, shl(5, mload(h))) } lt(p, e) { p := add(p, 32) } {
                let x := shr(242, shl(and(bit, 7), calldataload(add(pk.offset, shr(3, bit)))))
                ok := and(ok, lt(x, 12289))
                mstore(p, x)
                bit := add(bit, 14)
            }
        }
    }

    /// s2: sign bit, 7 low bits, then the high part in unary. Refuses -0, |s2| > 2047
    /// and any non-zero padding, so every s2 has exactly one encoding.
    function _decompress(bytes calldata sig)
        private view returns (bool ok, uint256[] memory s, uint256 norm)
    {
        s = new uint256[](n);
        uint256 bit = 41 * 8;
        assembly ("memory-safe") {
            ok := 1
            let p := add(s, 32)
            for { let e := add(p, shl(5, mload(s))) } lt(p, e) { p := add(p, 32) } {
                // at least 249 bits of the stream; a coefficient takes 24 at most
                let w := shl(and(bit, 7), calldataload(add(sig.offset, shr(3, bit))))
                let neg := shr(255, w)
                let v := and(shr(248, w), 0x7f)
                w := shl(8, w)
                bit := add(bit, 9)
                for { let k := 0 } iszero(shr(255, w)) { w := shl(1, w) } {
                    k := add(k, 1)
                    if gt(k, 15) { ok := 0 break }
                    v := add(v, 128)
                    bit := add(bit, 1)
                }
                if iszero(ok) { break }
                norm := add(norm, mul(v, v))
                if neg {
                    if iszero(v) { ok := 0 break }
                    v := sub(12289, v)
                }
                mstore(p, v)
            }
        }
        // `bit` may have run into whatever follows `sig` in calldata: refuse that here.
        uint256 end = sig.length * 8;
        if (!ok || bit > end) return (false, s, 0);
        for (; bit & 7 != 0; ++bit) {
            if ((uint8(sig[bit >> 3]) >> (7 - (bit & 7))) & 1 == 1) return (false, s, 0);
        }
        for (uint256 i = bit >> 3; i < sig.length; ++i) {
            if (sig[i] != 0) return (false, s, 0);
        }
    }

    // ------------------------------------------------------------ arithmetic
    function _pow(uint256 b, uint256 e) private pure returns (uint256 r) {
        r = 1;
        for (; e != 0; e >>= 1) {
            if (e & 1 == 1) r = mulmod(r, b, Q);
            b = mulmod(b, b, Q);
        }
    }

    /// t[bitreverse(k)] = x^k, by doubling: t[m + i] = t[i] * x^(n / 2m)
    function _table(uint256 x) private view returns (uint256[] memory t) {
        uint256 size = n;
        t = new uint256[](size);
        t[0] = 1;
        for (uint256 m = 1; m < size; m <<= 1) {
            uint256 f = _pow(x, size / (2 * m));
            assembly ("memory-safe") {
                let p := add(t, 32)
                let d := shl(5, m)
                for { let e := add(p, d) } lt(p, e) { p := add(p, 32) } {
                    mstore(add(p, d), mulmod(mload(p), f, 12289))
                }
            }
        }
    }

    function _ntt(uint256[] memory a, uint256[] memory w) private view {
        uint256 size = n;
        assembly ("memory-safe") {
            let A := add(a, 32)
            let W := add(w, 32)
            let t := shl(5, size)
            for { let m := 1 } lt(m, size) { m := shl(1, m) } {
                t := shr(1, t)
                let p := A
                for { let i := 0 } lt(i, m) { i := add(i, 1) } {
                    let s := mload(add(W, shl(5, add(m, i))))
                    for { let e := add(p, t) } lt(p, e) { p := add(p, 32) } {
                        let u := mload(p)
                        let v := mulmod(mload(add(p, t)), s, 12289)
                        mstore(p, addmod(u, v, 12289))
                        mstore(add(p, t), addmod(u, sub(12289, v), 12289))
                    }
                    p := add(p, t)
                }
            }
        }
    }

    function _intt(uint256[] memory a, uint256[] memory w) private view {
        uint256 size = n;
        uint256 inv = _pow(size, Q - 2);
        assembly ("memory-safe") {
            let A := add(a, 32)
            let W := add(w, 32)
            let t := 32
            for { let m := shr(1, size) } m { m := shr(1, m) } {
                let p := A
                for { let i := 0 } lt(i, m) { i := add(i, 1) } {
                    let s := mload(add(W, shl(5, add(m, i))))
                    for { let e := add(p, t) } lt(p, e) { p := add(p, 32) } {
                        let u := mload(p)
                        let v := mload(add(p, t))
                        mstore(p, addmod(u, v, 12289))
                        mstore(add(p, t), mulmod(add(u, sub(12289, v)), s, 12289))
                    }
                    p := add(p, t)
                }
                t := shl(1, t)
            }
            for { let e := add(A, shl(5, size)) } lt(A, e) { A := add(A, 32) } {
                mstore(A, mulmod(mload(A), inv, 12289))
            }
        }
    }

    // --------------------------------------------------------------- SHAKE256
    /// Falcon hash-to-point over a message shorter than one 136-byte block.
    function _hashToPoint(bytes memory m) private view returns (uint256[] memory c) {
        assert(m.length < 135);
        uint256[25] memory s;
        for (uint256 i; i < m.length; ++i) s[i >> 3] ^= uint256(uint8(m[i])) << (8 * (i & 7));
        s[m.length >> 3] ^= uint256(0x1f) << (8 * (m.length & 7));
        s[16] ^= 0x8000000000000000;
        c = new uint256[](n);
        uint256 p;
        uint256 end;
        assembly ("memory-safe") {
            p := add(c, 32)
            end := add(p, shl(5, mload(c)))
        }
        while (p < end) {
            _f1600(s);
            assembly ("memory-safe") {
                for { let i := 0 } and(lt(i, 544), lt(p, end)) { i := add(i, 32) } {
                    let lane := mload(add(s, i)) // four two-byte outputs, each read big-endian
                    for { let j := 0 } and(lt(j, 4), lt(p, end)) { j := add(j, 1) } {
                        let x := or(shl(8, and(lane, 0xff)), and(shr(8, lane), 0xff))
                        lane := shr(16, lane)
                        if lt(x, 61445) {
                            mstore(p, mod(x, 12289))
                            p := add(p, 32)
                        }
                    }
                }
            }
        }
    }

    /// Keccak-f[1600] on 25 lanes, one 64-bit lane per memory word. The round body is
    /// unrolled (theta into d0..d4, then rho, pi and chi row by row from `a` to `o`).
    function _f1600(uint256[25] memory s) private pure {
        assembly ("memory-safe") {
            function round(a, o, rc) {
                let c0 := xor(xor(xor(mload(a), mload(add(a, 160))), xor(mload(add(a, 320)), mload(add(a, 480)))), mload(add(a, 640)))
                let c1 := xor(xor(xor(mload(add(a, 32)), mload(add(a, 192))), xor(mload(add(a, 352)), mload(add(a, 512)))), mload(add(a, 672)))
                let c2 := xor(xor(xor(mload(add(a, 64)), mload(add(a, 224))), xor(mload(add(a, 384)), mload(add(a, 544)))), mload(add(a, 704)))
                let c3 := xor(xor(xor(mload(add(a, 96)), mload(add(a, 256))), xor(mload(add(a, 416)), mload(add(a, 576)))), mload(add(a, 736)))
                let c4 := xor(xor(xor(mload(add(a, 128)), mload(add(a, 288))), xor(mload(add(a, 448)), mload(add(a, 608)))), mload(add(a, 768)))
                let d0 := xor(c4, and(or(shl(1, c1), shr(63, c1)), 0xffffffffffffffff))
                let d1 := xor(c0, and(or(shl(1, c2), shr(63, c2)), 0xffffffffffffffff))
                let d2 := xor(c1, and(or(shl(1, c3), shr(63, c3)), 0xffffffffffffffff))
                let d3 := xor(c2, and(or(shl(1, c4), shr(63, c4)), 0xffffffffffffffff))
                let d4 := xor(c3, and(or(shl(1, c0), shr(63, c0)), 0xffffffffffffffff))
                {
                    let b0 := xor(mload(a), d0)
                    let b1 := xor(mload(add(a, 192)), d1)
                    b1 := and(or(shl(44, b1), shr(20, b1)), 0xffffffffffffffff)
                    let b2 := xor(mload(add(a, 384)), d2)
                    b2 := and(or(shl(43, b2), shr(21, b2)), 0xffffffffffffffff)
                    let b3 := xor(mload(add(a, 576)), d3)
                    b3 := and(or(shl(21, b3), shr(43, b3)), 0xffffffffffffffff)
                    let b4 := xor(mload(add(a, 768)), d4)
                    b4 := and(or(shl(14, b4), shr(50, b4)), 0xffffffffffffffff)
                    mstore(o, xor(xor(b0, and(not(b1), b2)), rc))
                    mstore(add(o, 32), xor(b1, and(not(b2), b3)))
                    mstore(add(o, 64), xor(b2, and(not(b3), b4)))
                    mstore(add(o, 96), xor(b3, and(not(b4), b0)))
                    mstore(add(o, 128), xor(b4, and(not(b0), b1)))
                }
                {
                    let b0 := xor(mload(add(a, 96)), d3)
                    b0 := and(or(shl(28, b0), shr(36, b0)), 0xffffffffffffffff)
                    let b1 := xor(mload(add(a, 288)), d4)
                    b1 := and(or(shl(20, b1), shr(44, b1)), 0xffffffffffffffff)
                    let b2 := xor(mload(add(a, 320)), d0)
                    b2 := and(or(shl(3, b2), shr(61, b2)), 0xffffffffffffffff)
                    let b3 := xor(mload(add(a, 512)), d1)
                    b3 := and(or(shl(45, b3), shr(19, b3)), 0xffffffffffffffff)
                    let b4 := xor(mload(add(a, 704)), d2)
                    b4 := and(or(shl(61, b4), shr(3, b4)), 0xffffffffffffffff)
                    mstore(add(o, 160), xor(b0, and(not(b1), b2)))
                    mstore(add(o, 192), xor(b1, and(not(b2), b3)))
                    mstore(add(o, 224), xor(b2, and(not(b3), b4)))
                    mstore(add(o, 256), xor(b3, and(not(b4), b0)))
                    mstore(add(o, 288), xor(b4, and(not(b0), b1)))
                }
                {
                    let b0 := xor(mload(add(a, 32)), d1)
                    b0 := and(or(shl(1, b0), shr(63, b0)), 0xffffffffffffffff)
                    let b1 := xor(mload(add(a, 224)), d2)
                    b1 := and(or(shl(6, b1), shr(58, b1)), 0xffffffffffffffff)
                    let b2 := xor(mload(add(a, 416)), d3)
                    b2 := and(or(shl(25, b2), shr(39, b2)), 0xffffffffffffffff)
                    let b3 := xor(mload(add(a, 608)), d4)
                    b3 := and(or(shl(8, b3), shr(56, b3)), 0xffffffffffffffff)
                    let b4 := xor(mload(add(a, 640)), d0)
                    b4 := and(or(shl(18, b4), shr(46, b4)), 0xffffffffffffffff)
                    mstore(add(o, 320), xor(b0, and(not(b1), b2)))
                    mstore(add(o, 352), xor(b1, and(not(b2), b3)))
                    mstore(add(o, 384), xor(b2, and(not(b3), b4)))
                    mstore(add(o, 416), xor(b3, and(not(b4), b0)))
                    mstore(add(o, 448), xor(b4, and(not(b0), b1)))
                }
                {
                    let b0 := xor(mload(add(a, 128)), d4)
                    b0 := and(or(shl(27, b0), shr(37, b0)), 0xffffffffffffffff)
                    let b1 := xor(mload(add(a, 160)), d0)
                    b1 := and(or(shl(36, b1), shr(28, b1)), 0xffffffffffffffff)
                    let b2 := xor(mload(add(a, 352)), d1)
                    b2 := and(or(shl(10, b2), shr(54, b2)), 0xffffffffffffffff)
                    let b3 := xor(mload(add(a, 544)), d2)
                    b3 := and(or(shl(15, b3), shr(49, b3)), 0xffffffffffffffff)
                    let b4 := xor(mload(add(a, 736)), d3)
                    b4 := and(or(shl(56, b4), shr(8, b4)), 0xffffffffffffffff)
                    mstore(add(o, 480), xor(b0, and(not(b1), b2)))
                    mstore(add(o, 512), xor(b1, and(not(b2), b3)))
                    mstore(add(o, 544), xor(b2, and(not(b3), b4)))
                    mstore(add(o, 576), xor(b3, and(not(b4), b0)))
                    mstore(add(o, 608), xor(b4, and(not(b0), b1)))
                }
                {
                    let b0 := xor(mload(add(a, 64)), d2)
                    b0 := and(or(shl(62, b0), shr(2, b0)), 0xffffffffffffffff)
                    let b1 := xor(mload(add(a, 256)), d3)
                    b1 := and(or(shl(55, b1), shr(9, b1)), 0xffffffffffffffff)
                    let b2 := xor(mload(add(a, 448)), d4)
                    b2 := and(or(shl(39, b2), shr(25, b2)), 0xffffffffffffffff)
                    let b3 := xor(mload(add(a, 480)), d0)
                    b3 := and(or(shl(41, b3), shr(23, b3)), 0xffffffffffffffff)
                    let b4 := xor(mload(add(a, 672)), d1)
                    b4 := and(or(shl(2, b4), shr(62, b4)), 0xffffffffffffffff)
                    mstore(add(o, 640), xor(b0, and(not(b1), b2)))
                    mstore(add(o, 672), xor(b1, and(not(b2), b3)))
                    mstore(add(o, 704), xor(b2, and(not(b3), b4)))
                    mstore(add(o, 736), xor(b3, and(not(b4), b0)))
                    mstore(add(o, 768), xor(b4, and(not(b0), b1)))
                }
            }
            let o := mload(0x40) // scratch after the free pointer: 25 lanes, then 24 constants
            let k := add(o, 800)
            mstore(add(k, 0), 0x1)
            mstore(add(k, 32), 0x8082)
            mstore(add(k, 64), 0x800000000000808a)
            mstore(add(k, 96), 0x8000000080008000)
            mstore(add(k, 128), 0x808b)
            mstore(add(k, 160), 0x80000001)
            mstore(add(k, 192), 0x8000000080008081)
            mstore(add(k, 224), 0x8000000000008009)
            mstore(add(k, 256), 0x8a)
            mstore(add(k, 288), 0x88)
            mstore(add(k, 320), 0x80008009)
            mstore(add(k, 352), 0x8000000a)
            mstore(add(k, 384), 0x8000808b)
            mstore(add(k, 416), 0x800000000000008b)
            mstore(add(k, 448), 0x8000000000008089)
            mstore(add(k, 480), 0x8000000000008003)
            mstore(add(k, 512), 0x8000000000008002)
            mstore(add(k, 544), 0x8000000000000080)
            mstore(add(k, 576), 0x800a)
            mstore(add(k, 608), 0x800000008000000a)
            mstore(add(k, 640), 0x8000000080008081)
            mstore(add(k, 672), 0x8000000000008080)
            mstore(add(k, 704), 0x80000001)
            mstore(add(k, 736), 0x8000000080008008)
            for { let e := add(k, 768) } lt(k, e) { k := add(k, 64) } {
                round(s, o, mload(k))
                round(o, s, mload(add(k, 32)))
            }
        }
    }
}
