"""QCore encrypted keystore for ML-DSA keys on TRON.

TIP-899 stores a witness PQ key as a plaintext hex JSON file. That leaves the
private key in the clear on disk. QCore encrypts the 32-byte ML-DSA seed under a
passphrase with scrypt and AES-256-GCM, so the file at rest is useless without
the passphrase and any tampering is caught by the GCM tag. The seed is enough
because ML-DSA key generation from a seed is reproducible, so load regenerates
the full key and the same address.

Author Paul O'Neil, founder of Quantova.
"""
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import qcore_mldsa as q

# scrypt work factor. 2**18 is the keystore norm, raise it for colder storage.
DEFAULT_N = 2 ** 18
R = 8
P = 1
DKLEN = 32


def _derive(passphrase, salt, n):
    return Scrypt(salt=salt, length=DKLEN, n=n, r=R, p=P).derive(passphrase.encode("utf-8"))


def create(seed, passphrase, n=DEFAULT_N):
    if len(seed) != 32:
        raise ValueError("ML-DSA seed must be 32 bytes")
    if not passphrase:
        raise ValueError("a passphrase is required")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(passphrase, salt, n)
    ciphertext = AESGCM(key).encrypt(nonce, seed, None)  # trailing 16 bytes are the tag
    pk = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    _, address = q.tron_address(pk)
    return {
        "version": 1,
        "scheme": "ML_DSA_44",
        "address": address,
        "crypto": {
            "cipher": "aes-256-gcm",
            "ciphertext": ciphertext.hex(),
            "nonce": nonce.hex(),
            "kdf": "scrypt",
            "kdfparams": {"n": n, "r": R, "p": P, "dklen": DKLEN, "salt": salt.hex()},
        },
    }


def load(keystore, passphrase):
    """Return the 32-byte seed. Raises InvalidTag on a wrong passphrase or tampering."""
    c = keystore["crypto"]
    kp = c["kdfparams"]
    key = Scrypt(salt=bytes.fromhex(kp["salt"]), length=kp["dklen"],
                 n=kp["n"], r=kp["r"], p=kp["p"]).derive(passphrase.encode("utf-8"))
    return AESGCM(key).decrypt(bytes.fromhex(c["nonce"]), bytes.fromhex(c["ciphertext"]), None)


def address_of(keystore, passphrase):
    seed = load(keystore, passphrase)
    pk = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    _, address = q.tron_address(pk)
    return address
