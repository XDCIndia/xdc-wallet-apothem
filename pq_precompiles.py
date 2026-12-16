"""Adds XDC's post-quantum verify precompiles to py-evm, doing REAL verification.

Same contract as the XDC client: input pk || sig || msg, pure mode, empty context,
32-byte 1 or 0, never reverts. 0x71 is an extra with BNB's order, pk || msg || sig.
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


def _slh(pk, sig, msg):
    try:
        return bool(slhdsa.PublicKey.from_digest(pk, slhdsa.sha2_128s).verify_pure(msg, sig))
    except Exception:
        return False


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
    }.items()}
    todo = [BaseComputation]
    while todo:
        cls = todo.pop()
        todo += cls.__subclasses__()
        if cls.__dict__.get("_precompiles"):
            cls._precompiles = {**cls._precompiles, **extra}
