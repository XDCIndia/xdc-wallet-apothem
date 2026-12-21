"""Signing side of HybridAccountV3: keys for each scheme and the Sigs tuple."""
import secrets
import slhdsa
from cryptography.hazmat.primitives.asymmetric import mldsa
from eth_keys import keys as ek
from eth_utils import keccak
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
EXECUTE, BATCH, CANCEL, ROTATE, CANCEL_ROTATION, MESSAGE = range(1, 7)
USEROP, SET_RECOVERY, CANCEL_RECOVERY, RECOVER = range(7, 11)
PK_SIG_MSG, PK_MSG_SIG, ABI_SCHEME_PK_MSG_SIG = 0, 1, 2
NO_ENTRYPOINT = "0x" + "00" * 20  # ERC-4337 off

# scheme -> (XDC precompile, public key bytes, signature bytes)
SCHEMES = {
    "ML-DSA-44": (0x0120, 1312, 2420),
    "ML-DSA-65": (0x0113, 1952, 3309),
    "ML-DSA-87": (0x0121, 2592, 4627),
    "SLH-DSA-SHA2-128s": (0x0115, 32, 7856),
}
# Schemes with no fixed-layout precompile, only xOne's generic 0x0101: (pk bytes, sig bytes).
# Kept out of SCHEMES because scripts deploy a fixed-layout verifier for each entry there.
GENERIC_ONLY = {"SLH-DSA-SHA2-192s": (48, 16224)}


def sizes(scheme):
    """(public key bytes, signature bytes) of any scheme this module can sign with."""
    return GENERIC_ONLY[scheme] if scheme in GENERIC_ONLY else tuple(SCHEMES[scheme][1:])

# xOne's generic PQ_VERIFY precompile (PrecompileVerifier layout ABI_SCHEME_PK_MSG_SIG):
# scheme -> scheme id, as measured on 5051 (client e43e5b7b). Unknown ids answer 0.
PQ_VERIFY = 0x0101
SCHEME_IDS = {
    "ML-DSA-65": 0x02,
    "ML-DSA-87": 0x03,
    "SLH-DSA-SHA2-128s": 0x04,
    "ML-DSA-44": 0x08,
    "SLH-DSA-SHA2-192s": 0x0C,
}
SLH = {"SLH-DSA-SHA2-128s": slhdsa.sha2_128s, "SLH-DSA-SHA2-192s": slhdsa.sha2_192s}


class PQKey:
    """A fresh key, or with a `seed` always the same one (see wallet_backup.py).

    The seed is 48 bytes, except SLH-DSA-SHA2-192s which takes 3 * 24 = 72."""

    def __init__(self, scheme, seed=None):
        self.scheme = scheme
        want = 3 * SLH[scheme].n if scheme in SLH and scheme != "SLH-DSA-SHA2-128s" else 48
        if seed is not None and len(seed) != want:
            raise ValueError("seed must be %d bytes" % want)
        if scheme.startswith("ML-DSA-"):
            cls = getattr(mldsa, "MLDSA%sPrivateKey" % scheme[7:])
            k = cls.generate() if seed is None else cls.from_seed_bytes(seed[:32])
            self.pk, self.sign = k.public_key().public_bytes_raw(), k.sign
        elif scheme in SLH:
            par, n = SLH[scheme], SLH[scheme].n
            if seed is None:
                kp = slhdsa.KeyPair.gen(par)
                self.pk, sec = kp.pub.digest(), kp.sec
            else:  # FIPS 205 keygen from sk_seed || sk_prf || pk_seed, n bytes each
                root = XMSS(par).node(seed[:n], 0, par.h_m, seed[2 * n:], Address(par.d - 1, 0))
                self.pk, sec = seed[2 * n:] + root, slhdsa.SecretKey.from_digest(seed + root, par)
            self.sign = sec.sign_pure
        else:
            raise ValueError(scheme)
        assert len(self.pk) == sizes(scheme)[0]

    @property
    def key_hash(self):
        return keccak(self.pk)


class Keyset:
    """An ECDSA owner plus post-quantum keys, each with its verifier contract."""

    def __init__(self, pq, verifiers):
        self.set_ecdsa(ek.PrivateKey(secrets.token_bytes(32)))
        self.pq, self.verifiers = pq, verifiers

    def set_ecdsa(self, key):
        self.ec, self.owner = key, key.public_key.to_checksum_address()

    @property
    def signers(self):
        return [(v, k.key_hash) for k, v in zip(self.pq, self.verifiers)]

    def ecdsa(self, h):
        s = self.ec.sign_msg_hash(h)
        r_, s_, v_ = s.r, s.s, s.v
        if s_ > ORDER // 2:
            s_, v_ = ORDER - s_, 1 - v_
        return v_ + 27, r_.to_bytes(32, "big"), s_.to_bytes(32, "big")

    def sigs(self, h):
        return (*self.ecdsa(h), [(k.pk, k.sign(h)) for k in self.pq])


def auth(acct, keyset, kind, payload, channel=0, deadline=2**40, sequence=None):
    seq = acct.functions.sequences(channel).call() if sequence is None else sequence
    h = acct.functions.digest(kind, channel, seq, deadline, payload).call()
    return (channel, deadline, keyset.sigs(h))
