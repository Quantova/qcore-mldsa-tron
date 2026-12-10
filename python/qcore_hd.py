"""QCore hierarchical deterministic derivation for ML-DSA keys on TRON.

ML-DSA key generation takes a 32 byte seed and is reproducible, so a wallet can
hold one mnemonic and derive every ML-DSA account from it. The path is walked
with SLIP-0010 over the ed25519 node function, hardened at every level, because
a lattice key has no public child derivation. The 32 byte node private key is
the ML-DSA seed.

Path, m / 44' / 195' / account' / change' / index', 195 is the TRON coin type.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import mldsa

import qcore_mldsa as q

HARDENED = 0x80000000
TRON_COIN_TYPE = 195


def mnemonic_to_seed(mnemonic, passphrase=""):
    """BIP-39 seed, PBKDF2 HMAC SHA512, 2048 rounds."""
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode("utf-8"),
                               ("mnemonic" + passphrase).encode("utf-8"), 2048, 64)


def _master(seed):
    i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    return i[:32], i[32:]                       # key, chain code


def _child(key, chain_code, index):
    # SLIP-0010 ed25519 is hardened only; the data is 0x00 then the parent key
    # then the index as a big-endian uint32
    data = b"\x00" + key + index.to_bytes(4, "big")
    i = hmac.new(chain_code, data, hashlib.sha512).digest()
    return i[:32], i[32:]


def derive_seed(mnemonic, account=0, change=0, index=0, passphrase=""):
    """Return the 32 byte ML-DSA seed for a TRON account path."""
    key, cc = _master(mnemonic_to_seed(mnemonic, passphrase))
    for level in (44, TRON_COIN_TYPE, account, change, index):
        key, cc = _child(key, cc, level + HARDENED)
    return key


def derive_account(mnemonic, account=0, change=0, index=0, passphrase=""):
    """Return (ml_dsa_seed, raw_public_key, tron_address) for a path."""
    seed = derive_seed(mnemonic, account, change, index, passphrase)
    sk = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
    pk = sk.public_key().public_bytes_raw()
    addr_hex, addr_b58 = q.tron_address(pk)
    return seed, pk, addr_b58
