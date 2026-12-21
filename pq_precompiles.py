"""Adds XDC's post-quantum verify precompiles to py-evm, doing REAL verification.

Same contract as the XDC client: input pk || sig || msg, pure mode, empty context,
32-byte 1 or 0, never reverts. 0x71 is an extra with BNB's order, pk || msg || sig.

0x0101 is xOne's generic PQ_VERIFY (XDPoS PQ v0.5), emulated from xOneRS
crates/xone-evm/src/precompiles.rs (run_pq_verify_0101 / decode_pq_verify_abi, e43e5b7b):
input = canonical abi.encode(uint256 schemeId, bytes pk, bytes msg, bytes sig), every
offset >= 128 and 32-aligned, zero padding, at most 64 KiB (the extended cap, live on
5051). Anything malformed or an unknown scheme id answers 0. Scheme ids measured live on
5051: 2 ML-DSA-65, 3 ML-DSA-87, 4 SLH-DSA-SHA2-128s, 8 ML-DSA-44, 0x0c SLH-DSA-SHA2-192s.
LAST_0101 keeps the raw inputs so tests can compare them byte for byte with the live probe.
"""
import slhdsa
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from eth.vm.computation import BaseComputation
import eth.vm.forks  # noqa: F401  (defines every fork's computation class)


def _ml(cls):
    def check(pk, sig, msg):
        try:
            cls.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
    return check


def _slh_par(par):
    def check(pk, sig, msg):
        try:
            return bool(slhdsa.PublicKey.from_digest(pk, par).verify_pure(msg, sig))
        except Exception:
            return False
    return check


_slh = _slh_par(slhdsa.sha2_128s)

PQ_VERIFY = 0x0101
PQ_VERIFY_MAX_INPUT = 64 * 1024
SCHEME_IDS = {  # id -> check(pk, sig, msg)
    0x02: _ml(mldsa.MLDSA65PublicKey),
    0x03: _ml(mldsa.MLDSA87PublicKey),
    0x04: _slh,
    0x08: _ml(mldsa.MLDSA44PublicKey),
    0x0C: _slh_par(slhdsa.sha2_192s),
}
LAST_0101 = []


def _abi_usize(word):
    if len(word) != 32 or any(word[:24]):
        return None
    return int.from_bytes(word[24:], "big")


def _abi_bytes(d, offset_word):
    off = _abi_usize(offset_word)
    if off is None or off < 128 or off % 32:
        return None
    ln = _abi_usize(d[off:off + 32])
    if ln is None:
        return None
    start, end, pad_end = off + 32, off + 32 + ln, off + 32 + (ln + 31) // 32 * 32
    if pad_end > len(d) or any(d[end:pad_end]):
        return None
    return d[start:end]


def decode_0101(d):
    """(schemeId, pk, msg, sig) or None, exactly as decode_pq_verify_abi decides."""
    if len(d) > PQ_VERIFY_MAX_INPUT or len(d) < 128 or any(d[:30]):
        return None
    parts = [_abi_bytes(d, d[32 * i:32 * i + 32]) for i in (1, 2, 3)]
    if any(p is None for p in parts):
        return None
    return (int.from_bytes(d[30:32], "big"), *parts)


def pq_verify_0101(d):
    call = decode_0101(d)
    if call is None or call[0] not in SCHEME_IDS:
        return False
    sid, pk, msg, sig = call
    return SCHEME_IDS[sid](pk, sig, msg)


def _generic(comp):
    d = bytes(comp.msg.data)
    LAST_0101.append(d)
    comp.consume_gas(16_000, reason="pq verify 0x0101")
    comp.output = int(pq_verify_0101(d)).to_bytes(32, "big")
    return comp


def _pre(check, npk, nsig, msg_first=False):
    def run(comp):
        d = bytes(comp.msg.data)
        comp.consume_gas(16_000, reason="pq verify")
        ok = False
        if len(d) >= npk + nsig:
            if msg_first:
                ok = check(d[:npk], d[len(d) - nsig:], d[npk:len(d) - nsig])
            else:
                ok = check(d[:npk], d[npk:npk + nsig], d[npk + nsig:])
        comp.output = int(ok).to_bytes(32, "big")
        return comp
    return run


def install():
    extra = {addr.to_bytes(20, "big"): fn for addr, fn in {
        0x0113: _pre(_ml(mldsa.MLDSA65PublicKey), 1952, 3309),
        0x0120: _pre(_ml(mldsa.MLDSA44PublicKey), 1312, 2420),
        0x0115: _pre(_slh, 32, 7856),
        0x0071: _pre(_ml(mldsa.MLDSA44PublicKey), 1312, 2420, msg_first=True),
        PQ_VERIFY: _generic,
    }.items()}
    todo = [BaseComputation]
    while todo:
        cls = todo.pop()
        todo += cls.__subclasses__()
        if cls.__dict__.get("_precompiles"):
            cls._precompiles = {**cls._precompiles, **extra}
