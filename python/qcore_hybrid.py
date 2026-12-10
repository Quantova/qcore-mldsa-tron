"""QCore composite hybrid signature, secp256k1 bound to ML-DSA.

During migration a single authenticator carries both a classical secp256k1
signature and an ML-DSA signature over the same target, and verification only
passes when both pass. The chain stays safe if either primitive is later broken,
which is the defence in depth TIP-899 leaves to separate signers today.

The composite public key is the secp256k1 point then the ML-DSA public key, and
the address binds to the whole of it so neither half can be swapped.

Author Paul O'Neil, founder of Quantova.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils

import qcore_mldsa as q

_PREHASH = utils.Prehashed(hashes.SHA256())


def generate_keypair():
    ecdsa = ec.generate_private_key(ec.SECP256K1())
    ml = mldsa.MLDSA44PrivateKey.generate()
    return ecdsa, ml


def composite_public_key(ecdsa_priv, ml_priv):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    ec_pk = ecdsa_priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    ml_pk = ml_priv.public_key().public_bytes_raw()
    return ec_pk, ml_pk


def sign(ecdsa_priv, ml_priv, target32):
    # target32 is the 32-byte signing target, already the digest TRON signs
    ecdsa_sig = ecdsa_priv.sign(target32, ec.ECDSA(_PREHASH))
    ml_sig = ml_priv.sign(target32)
    return ecdsa_sig, ml_sig


def verify(ec_pk_bytes, ml_pk_bytes, target32, ecdsa_sig, ml_sig):
    # both halves must verify over the same target, or the composite is rejected
    try:
        ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), ec_pk_bytes)
        ec_pub.verify(ecdsa_sig, target32, ec.ECDSA(_PREHASH))
    except (InvalidSignature, ValueError):
        return False
    if not q.verify(ml_pk_bytes, target32, ml_sig, "ML-DSA-44"):
        return False
    return True


def composite_address(ec_pk_bytes, ml_pk_bytes):
    return q.tron_address(ec_pk_bytes + ml_pk_bytes)
