"""Test signers for the schemes that have no Python package we already use.

Throwaway keys only. Importing this module adds Falcon-512, Falcon-1024 and leanXMSS
to hybrid_v3.SCHEMES and hybrid_v3.PQKey.
"""
import os, secrets, sys
from eth_utils import keccak
import hybrid_v3

hybrid_v3.SCHEMES.update({  # no precompile for these: FalconVerifier.sol, LeanXmssVerifier.sol
    "Falcon-512": (0, 897, 666),
    "Falcon-1024": (0, 1793, 1280),
    "leanXMSS": (0, 36, 1894),
})


def falcon_key(n):
    """Thomas Prest's falcon.py (MIT). FALCON_PY is the path of its checkout."""
    if os.environ["FALCON_PY"] not in sys.path:
        sys.path.append(os.environ["FALCON_PY"])
    import falcon
    scheme = falcon.Falcon(n)
    sk, vk = scheme.keygen()
    logn = n.bit_length() - 1
    bits = "".join(format(c, "014b") for c in falcon.deserialize_to_poly(vk, n))
    # falcon.py packs the key its own way; the Falcon specification wants logn, then big-endian
    pk = bytes([logn]) + int(bits, 2).to_bytes(len(bits) // 8, "big")
    # falcon.py marks signatures 0x30|logn, the xOne nets 0x20|logn; the rest is the same
    return pk, lambda h: bytes([0x20 | logn]) + scheme.sign(sk, h)[1:]


class LeanXmssKey:
    """leanXMSS-Keccak256-144 with 2**BITS usable leaves.

    A full key has 2**32 leaves, far too many to build for a test, so the upper siblings of
    the height-32 tree are random filler. `leaf` only goes up and is NOT saved to disk."""
    BITS = 3

    def __init__(self):
        self.seed, self.p, self.leaf = secrets.token_bytes(32), secrets.token_bytes(18), 0
        self.levels = [[self._leaf(e) for e in range(1 << self.BITS)]]
        for l in range(1, self.BITS + 1):
            b = self.levels[-1]
            self.levels.append([self._th(2, 0, l, i, b[2 * i] + b[2 * i + 1])
                                for i in range(len(b) // 2)])
        node = self.levels[-1][0]
        self.upper = [secrets.token_bytes(18) for _ in range(self.BITS, 32)]
        for l, s in enumerate(self.upper, self.BITS):
            node = self._th(2, 0, l + 1, 0, node + s)
        self.pk = node + self.p

    def _th(self, t, a, b, c, x):
        adrs = bytes(9) + bytes([t]) + b"".join(v.to_bytes(4, "big") for v in (a, b, c))
        return keccak(self.p + adrs + x)[:18]

    def _chain(self, e, i, upto):
        v = keccak(self.seed + e.to_bytes(4, "big") + bytes([i]))[:18]
        for k in range(upto):
            v = self._th(0, e, i, k, v)
        return v

    def _leaf(self, e):
        return self._th(1, e, 0, 0, b"".join(self._chain(e, i, 3) for i in range(72)))

    def sign(self, h):
        e, self.leaf = self.leaf, self.leaf + 1
        if e >= 1 << self.BITS:
            raise RuntimeError("no unused leaf left")
        tail = (self.p + self.pk[:18] + b"\x00\x1aleanXMSS:n18:h32:w4v72T147" + h + b"XDCW"
                + e.to_bytes(4, "big"))
        base, k, odd = secrets.token_bytes(10), 0, int("55" * 18, 16)
        while True:  # about 130,000 tries until the 72 two-bit digits sum to 147
            r = base + k.to_bytes(8, "big")
            k += 1
            d = int.from_bytes(keccak(r + tail)[:18], "big")
            if (d & odd).bit_count() + 2 * ((d >> 1) & odd).bit_count() == 147:
                break
        x = [(d >> (142 - 2 * i)) & 3 for i in range(72)]
        path = [self.levels[l][(e >> l) ^ 1] for l in range(self.BITS)] + self.upper
        return (e.to_bytes(4, "little") + r
                + b"".join(self._chain(e, i, x[i]) for i in range(72)) + b"".join(path))


class ExtraKey(hybrid_v3.PQKey):
    def __init__(self, scheme):
        if scheme.startswith("Falcon-"):
            self.scheme = scheme
            self.pk, self.sign = falcon_key(int(scheme[7:]))
        elif scheme == "leanXMSS":
            self.scheme, k = scheme, LeanXmssKey()
            self.pk, self.sign = k.pk, k.sign
        else:
            super().__init__(scheme)
        assert len(self.pk) == hybrid_v3.SCHEMES[scheme][1]
