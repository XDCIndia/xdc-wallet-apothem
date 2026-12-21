"""One backup for every key of a HybridAccountV3 wallet.

The wallet needs ALL its signatures and has no recovery path, so losing one key locks
the money. Here every key comes from one 32-byte secret, kept as 24 BIP-39 words and,
if wanted, as a password-encrypted file.

    secret = new_secret(); print(to_words(secret))      # write these down
    ks = keyset(secret, ["ML-DSA-65"], [verifier])      # same secret, same keys
    save("wallet.json", secret, password); secret = load("wallet.json", password)

The wallet's address comes back too: wallet_address.wallet_address() from these keys and
the same index gives the address HybridDeployer.deployWithProof uses.

Whoever gets the secret gets every key at once. The words are an encoding of the secret
only: other wallets accept them but derive different keys from them.
"""
import json, os, secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from eth_account.hdaccount.mnemonic import Mnemonic
from eth_keys import keys as ek
from hybrid_v3 import ORDER, Keyset, PQKey

_M = Mnemonic()  # English
_N, _R, _P = 2**17, 8, 1  # scrypt: about 128 MB and 0.5 s per guess


def new_secret():
    return secrets.token_bytes(32)


def to_words(secret):
    if len(secret) != 32:
        raise ValueError("the secret must be 32 bytes")
    return _M.to_mnemonic(secret)


def from_words(words):
    """Raises ValueError for a mistyped, missing or swapped word (checksum)."""
    words = " ".join(words.lower().split())
    if len(words.split()) != 24 or not _M.is_mnemonic_valid(words):
        raise ValueError("these are not 24 valid backup words")
    n = 0
    for w in words.split():
        n = n << 11 | _M.wordlist.index(w)
    return (n >> 8).to_bytes(32, "big")


def _derive(secret, label, index, size):
    info = f"XDC-HybridAccount-v3/{index}/{label}".encode()
    return HKDF(hashes.SHA256(), size, None, info).derive(secret)


def _tag(label, generation):
    """Generation 0 is the wallet as created; a key change moves to the next generation."""
    return label if generation == 0 else f"{label}/g{generation}"


def seed(secret, scheme, index=0, generation=0):
    """The key seed of one scheme: 48 bytes, 72 for SLH-DSA-SHA2-192s (3 * n)."""
    return _derive(secret, _tag(scheme, generation), index, 72 if scheme == "SLH-DSA-SHA2-192s" else 48)


def ecdsa_key(secret, index=0, generation=0):
    d = int.from_bytes(_derive(secret, _tag("ECDSA-secp256k1", generation), index, 48), "big") % (ORDER - 1) + 1
    return ek.PrivateKey(d.to_bytes(32, "big"))


def keyset(secret, schemes, verifiers, index=0, generation=0):
    """The wallet keys for `schemes`. `index` gives independent wallets from one secret,
    `generation` the keys a rotation moves to (app/src/backup.ts uses the same rule)."""
    if len(secret) != 32:
        raise ValueError("the secret must be 32 bytes")
    if len(set(schemes)) != len(schemes):
        raise ValueError("each scheme can be used once per index")
    ks = Keyset([PQKey(s, seed(secret, s, index, generation)) for s in schemes], verifiers)
    ks.set_ecdsa(ecdsa_key(secret, index, generation))
    return ks


def _key(password, salt, n, r, p):
    return Scrypt(salt, 32, n, r, p).derive(password.encode())


def save(path, secret, password):
    """Writes a new file, readable by this user only. Never overwrites one."""
    if len(secret) != 32:
        raise ValueError("the secret must be 32 bytes")
    if len(password) < 10:
        raise ValueError("use a password of at least 10 characters")
    head = {"version": 1, "kdf": "scrypt", "n": _N, "r": _R, "p": _P,
            "salt": secrets.token_hex(16), "nonce": secrets.token_hex(12)}
    key = _key(password, bytes.fromhex(head["salt"]), _N, _R, _P)
    box = AESGCM(key).encrypt(bytes.fromhex(head["nonce"]), secret, _aad(head))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({**head, "ciphertext": box.hex()}, f, indent=1)


def _aad(head):
    return json.dumps(head, sort_keys=True).encode()


def load(path, password):
    with open(path) as f:
        head = json.load(f)
    box = bytes.fromhex(head.pop("ciphertext"))
    if (head.get("version"), head.get("kdf"), head.get("n"), head.get("r"), head.get("p")) != (1, "scrypt", _N, _R, _P):
        raise ValueError("unknown backup format")
    try:
        key = _key(password, bytes.fromhex(head["salt"]), _N, _R, _P)
        return AESGCM(key).decrypt(bytes.fromhex(head["nonce"]), box, _aad(head))
    except InvalidTag:
        raise ValueError("wrong password, or the file was changed") from None
